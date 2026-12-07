from rest_framework.views import APIView, Response
import cloudinary.uploader
from rest_framework import status
from rest_framework.exceptions import NotFound
import logging
from rest_framework.viewsets import GenericViewSet
from rest_framework.mixins import CreateModelMixin, RetrieveModelMixin
from rest_framework.decorators import action
from django.db.models import Max
from django.core.cache import cache
from jobs.models import Job
from google.genai.errors import APIError
from django.shortcuts import get_object_or_404
from django.utils import timezone

from .services.cover_letter_generator import generate_cover_letter
from .services.job_matcher import analyze_resume_job_match
from .serializers import JobAIPromptSerializer
from .services.document_extractor import extract_text, extract_text_from_bytes
from .models import Candidate, Resume, ResumeUploadAttempt
from core.serializers import ProfilePictureSerializer
from accounts.permissions import IsCandidate
from rest_framework.generics import RetrieveUpdateAPIView
from .serializers import (
    CandidateSerializer,
    ResumeSerializer,
    ResumeUploadSerializer,
    ResumeJobRequestSerializer,
    GenerateCoverLetterRequestSerializer,
    CoverLetterAssistantSerializer,
)
from .services.gemini_service import AIResponseBlockedError, AIServiceError
from .services.cover_letter_assistant import cover_letter_assistant
from rest_framework.parsers import MultiPartParser, JSONParser
from django.db import transaction
from .services.resume_upload import (
    upload_resume,
    delete_resume_if_unused,
    validate_resume,
)

logger = logging.getLogger(__name__)


class CandidateProfileView(RetrieveUpdateAPIView):
    """
    Handle Updation of Profile and retrieval of profile data for candidate
    """

    permission_classes = [IsCandidate]
    serializer_class = CandidateSerializer

    def get_object(self):
        return self.request.user


class CandidateProfilePhotoView(APIView):
    """
    Handle updating and deleting candidate profile picture
    """

    permission_classes = [IsCandidate]

    def patch(self, request):
        serializer = ProfilePictureSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        image = serializer.validated_data["profile_picture"]

        # upload new picture to cloudinary
        try:
            upload_res = cloudinary.uploader.upload(image, folder="profile_pictures")
        except Exception as e:
            logger.error(f"Failed to upload new profile picture: {e}")
            return Response(
                {"detail": "Failed to upload profile picture."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        img_url = upload_res.get("secure_url")
        public_id = upload_res.get("public_id")

        try:
            profile, created = Candidate.objects.get_or_create(user=request.user)
        except Exception as e:
            logger.error(f"Failed to get/create profile: {e}")
            return Response(
                {"detail": "Failed to process profile."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        old_public_id = profile.profile_picture_public_id
        profile.profile_picture = img_url
        profile.profile_picture_public_id = public_id

        try:
            profile.save()
        except Exception as e:
            logger.error(f"Failed to save profile with new picture: {e}")
            return Response(
                {"detail": "Failed to save profile."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        # delete old picture from cloudinary
        if old_public_id:
            try:
                cloudinary.uploader.destroy(old_public_id, invalidate=True)
            except Exception as e:
                logger.error(f"Failed to delete old profile picture: {e}")
        return Response({"profile_picture": img_url}, status=status.HTTP_200_OK)

    def delete(self, request):
        # get profile
        try:
            profile = Candidate.objects.get(user=request.user)
        except Candidate.DoesNotExist:
            return Response(
                {"detail": "Profile not found."}, status=status.HTTP_404_NOT_FOUND
            )

        # store old public id before clearing picture
        old_public_id = profile.profile_picture_public_id

        # save profile with picture fields cleared
        profile.profile_picture = None
        profile.profile_picture_public_id = None
        try:
            profile.save()
        except Exception as e:
            logger.error(f"Failed to remove profile picture: {e}")
            return Response(
                {"detail": "Failed to remove profile picture."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        # remove image from cloudinary if exists
        try:
            if old_public_id:
                cloudinary.uploader.destroy(old_public_id, invalidate=True)
        except Exception as e:
            logger.error(f"Failed to delete profile picture from cloudinary: {e}")
        return Response(
            {"detail": "Profile picture removed."}, status=status.HTTP_200_OK
        )


class CandidateProfileResumeUploadView(APIView):
    """
    Handle uploading or changing candidate default resume
    """

    permission_classes = [IsCandidate]
    parser_classes = [MultiPartParser]

    def patch(self, request):
        serializer = ResumeUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        resume, created, is_replay = upload_resume(
            user=request.user,
            file=serializer.validated_data["file"],
            upload_key=serializer.validated_data["upload_key"],
            purpose=ResumeUploadAttempt.Purpose.PROFILE,
        )

        return Response(
            {
                "resume": ResumeSerializer(resume).data,
                "created": created,
                "is_replay": is_replay,
            },
            status=status.HTTP_200_OK,
        )

    def delete(self, request):
        try:
            with transaction.atomic():
                candidate = (
                    Candidate.objects.select_for_update()
                    .filter(user=request.user)
                    .first()
                )

                if candidate is None:
                    return Response(
                        {"detail": "Profile not found."},
                        status=status.HTTP_404_NOT_FOUND,
                    )

                prev_resume_id = candidate.default_resume_id

                if prev_resume_id is None:
                    return Response(
                        {"detail": "No resume to remove."},
                        status=status.HTTP_404_NOT_FOUND,
                    )

                candidate.default_resume = None
                candidate.save(update_fields=["default_resume"])

                delete_resume_if_unused(
                    candidate_id=candidate.pk,
                    resume_id=prev_resume_id,
                )

        except Exception:
            logger.exception("default resume remove failed.")
            return Response(
                {
                    "detail": "Something went wrong. Unable to remove, Please try again..."
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(
            {"detail": "Resume removed"},
            status=status.HTTP_200_OK,
        )


class ResumeViewSet(CreateModelMixin, RetrieveModelMixin, GenericViewSet):

    permission_classes = [IsCandidate]
    serializer_class = ResumeSerializer
    parser_classes = [MultiPartParser]
    pagination_class = None

    def get_queryset(self):
        return Resume.objects.filter(candidate__user=self.request.user).order_by(
            "-created_at"
        )

    def create(self, request):
        serializer = ResumeUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        resume, created, is_replay = upload_resume(
            user=request.user,
            file=serializer.validated_data["file"],
            upload_key=serializer.validated_data["upload_key"],
            purpose=ResumeUploadAttempt.Purpose.APPLICATION,
        )

        # Preserve the existing flat response shape for this endpoint.
        response_data = {
            **ResumeSerializer(resume).data,
            "created": created,
            "is_replay": is_replay,
        }

        return Response(
            response_data,
            status=(
                status.HTTP_201_CREATED
                if created and not is_replay
                else status.HTTP_200_OK
            ),
        )

    @action(detail=False, methods=["get"], url_path="recent")
    def recent(self, request):
        candidate = request.user.candidate

        resumes = (
            Resume.objects.filter(
                candidate=candidate, applications__candidate=candidate
            )
            .annotate(last_used=Max("applications__applied_at"))
            .distinct()
            .order_by("-last_used")[:3]
        )

        return Response(
            self.get_serializer(resumes, many=True).data,
            status=status.HTTP_200_OK,
        )


RESUME_TEXT_CACHE_TTL = 86400
AI_MATCH_CACHE_TTL = 86400


def _get_candidate(user):
    candidate = Candidate.objects.filter(user=user).first()
    if candidate is None:
        raise NotFound("Candidate profile not found.")
    return candidate


def _resolve_resume_source(candidate, *, resume_id=None, uploaded_file=None):
    """Return (file_hash, extractor_fn) for a saved Resume or uploaded resume file."""
    if resume_id is not None:
        try:
            resume = Resume.objects.get(id=resume_id, candidate=candidate)
        except Resume.DoesNotExist as exc:
            raise NotFound("Resume not found.") from exc

        file_hash = resume.file_hash or f"resume-{resume.id}"
        return file_hash, lambda: extract_text(resume.file_url)

    file_bytes, _filename, extension, file_hash, _fingerprint = validate_resume(
        uploaded_file
    )
    return file_hash, lambda: extract_text_from_bytes(file_bytes, extension)


def _get_cached_resume_text(candidate_id, file_hash, extract_fn):
    """Return extracted resume text, caching per candidate and resume content hash."""
    cache_key = f"resume_text:{candidate_id}:{file_hash}"
    cached_text = cache.get(cache_key)
    if cached_text:
        return cached_text

    resume_text = extract_fn()
    if not resume_text or not resume_text.strip():
        raise ValueError("The resume contains no readable text.")

    cache.set(cache_key, resume_text, timeout=RESUME_TEXT_CACHE_TTL)
    return resume_text


class AnalyzeMatchView(APIView):
    """
    Perform Ai-driven analysis matching a candidate's resume against a job's requirements.
    """

    permission_classes = [IsCandidate]
    parser_classes = [MultiPartParser, JSONParser]

    def post(self, request):
        """
        Processes candidate matching request. Checks cache before invoking AI service.
        """
        serializer = ResumeJobRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        try:
            job = Job.objects.get(id=data["job_id"], is_active=True)
        except Job.DoesNotExist:
            return Response(
                {"detail": "Job not found."}, status=status.HTTP_404_NOT_FOUND
            )

        candidate = _get_candidate(request.user)
        file_hash, extract_fn = _resolve_resume_source(
            candidate,
            resume_id=data.get("resume_id"),
            uploaded_file=data.get("resume_file"),
        )

        cache_key = f"ai_match:{candidate.id}:{job.id}:{file_hash}"
        cached_result = cache.get(cache_key)
        if cached_result:
            return Response(cached_result, status=status.HTTP_200_OK)

        try:
            resume_text = _get_cached_resume_text(candidate.id, file_hash, extract_fn)
        except ValueError as exc:
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            match_result = analyze_resume_job_match(
                JobAIPromptSerializer(job).data, resume_text
            )
        except APIError as e:
            logger.error(f"AI service API failure: {e}")
            return Response(
                {"detail": "AI service is currently unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        except Exception as e:
            logger.error(f"Unexpected internal error: {e}", exc_info=True)
            return Response(
                {"detail": "An internal error occurred while processing your request."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        cache.set(cache_key, match_result, timeout=AI_MATCH_CACHE_TTL)
        return Response(match_result, status=status.HTTP_200_OK)


class GenerateCoverLetterView(APIView):
    """Generate a cover letter draft without saving it."""

    permission_classes = [IsCandidate]
    parser_classes = [MultiPartParser, JSONParser]

    def post(self, request):
        request_serializer = GenerateCoverLetterRequestSerializer(data=request.data)
        request_serializer.is_valid(raise_exception=True)
        data = request_serializer.validated_data

        job = get_object_or_404(
            Job,
            id=data["job_id"],
            is_active=True,
            application_deadline__gte=timezone.localdate(),
        )
        candidate = _get_candidate(request.user)
        resume_id = data.get("resume_id")
        file_hash, extract_fn = _resolve_resume_source(
            candidate,
            resume_id=resume_id,
            uploaded_file=data.get("uploaded_file"),
        )

        try:
            resume_text = _get_cached_resume_text(candidate.id, file_hash, extract_fn)
        except ValueError as exc:
            logger.warning(
                "Cover-letter resume extraction failed: resume_id=%s file_hash=%s",
                resume_id,
                file_hash,
            )
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        job_details = JobAIPromptSerializer(job).data

        try:
            result = generate_cover_letter(
                job_details=job_details,
                resume_text=resume_text,
            )
        except AIResponseBlockedError:
            logger.warning(
                "Cover letter generation failed: job_id=%s resume_id=%s file_hash=%s",
                job.id,
                resume_id,
                file_hash,
            )

            return Response(
                {"detail": "The AI service could not process this content."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except AIServiceError:
            logger.warning(
                "Cover letter generation blocked: job_id=%s resume_id=%s file_hash=%s",
                job.id,
                resume_id,
                file_hash,
            )
            return Response(
                {"detail": "Ai generation failed. Please try again later."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        except APIError as exc:
            logger.error(
                "Unexpected cover-letter generation failure: type=%s",
                type(exc).__name__,
            )
            return Response(
                {"detail": "An internal error occured during generation."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return Response(result, status=status.HTTP_200_OK)


class AiCoverLetterAssistant(APIView):
    """Respond to a message or propose an updated cover letter without saving."""

    permission_classes = [IsCandidate]
    parser_classes = [MultiPartParser, JSONParser]

    def post(self, request):
        request_serializer = CoverLetterAssistantSerializer(data=request.data)
        request_serializer.is_valid(raise_exception=True)
        data = request_serializer.validated_data

        job = get_object_or_404(
            Job,
            id=data["job_id"],
            is_active=True,
            application_deadline__gte=timezone.localdate(),
        )
        candidate = _get_candidate(request.user)
        resume_id = data.get("resume_id")
        file_hash, extract_fn = _resolve_resume_source(
            candidate,
            resume_id=resume_id,
            uploaded_file=data.get("uploaded_file"),
        )

        try:
            resume_text = _get_cached_resume_text(candidate.id, file_hash, extract_fn)
        except ValueError as exc:
            logger.warning(
                "assistant resume extraction failed: resume_id=%s file_hash=%s",
                resume_id,
                file_hash,
            )
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        job_details = JobAIPromptSerializer(job).data

        try:
            result = cover_letter_assistant(
                job_details=job_details,
                resume_text=resume_text,
                current_cover_letter=data["current_cover_letter"],
                message=data["message"],
                history=data["history"],
            )
        except AIResponseBlockedError:
            logger.warning(
                "cover letter assistant response blocked, job_id=%s resume_id=%s file_hash=%s",
                job.id,
                resume_id,
                file_hash,
            )
            return Response(
                {"detail": "The AI service could not process this content."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except AIServiceError:
            logger.warning(
                "cover letter assistant service failed. job_id=%s, resume_id=%s file_hash=%s",
                job.id,
                resume_id,
                file_hash,
            )
            return Response(
                {
                    "detail": "The writing assistant is unavailable. Please try again later."
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        except APIError as exc:
            logger.error(
                "unexpeced cover letter assistant api failuer: type=%s",
                type(exc).__name__,
            )
            return Response(
                {
                    "detail": "The writing assistant is unavailable. Please try again later."
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(result, status=status.HTTP_200_OK)
