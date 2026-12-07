from collections.abc import Mapping
import json

from django.http import QueryDict
from rest_framework import serializers

from .models import Candidate, Resume
from accounts.models import User
from jobs.models import Job

CANDIDATE_PROFILE_FIELDS = [
    "headline",
    "qualification",
    "professional_skills",
    "experience_years",
    "profile_picture",
    "profile_picture_public_id",
    "default_resume",
]

class ResumeUploadSerializer(serializers.Serializer):
    file = serializers.FileField(
        write_only=True,
        allow_empty_file=False,
    )
    upload_key = serializers.UUIDField(write_only=True)


class ResumeSerializer(serializers.ModelSerializer):
    class Meta:
        model = Resume
        fields = [
            "id",
            "file_url",
            "public_id",
            "file_name",
            "created_at",
        ]
        read_only_fields = fields

class CandidateProfileSerializer(serializers.ModelSerializer):
    """
    Serializer for CandidateProfile model with validation for profile fields.
    """

    default_resume = ResumeSerializer(read_only=True)
    class Meta:
        model = Candidate
        fields = CANDIDATE_PROFILE_FIELDS
    
    def validate_headline(self, value):
        value = value.strip()
        if value == "":
            return value
        if value.isdigit():
            raise serializers.ValidationError(
                "Headline cannot contain only numbers."
            )
        return value
    def validate_qualification(self, value):
        value = value.strip()
        if value == "":
            return value
        if value.isdigit():
            raise serializers.ValidationError(
                "Qualification cannot contain only numbers."
            )
        return value
    def validate_professional_skills(self, skills):
        cleaned_skills = []

        if len(skills) > 10:
            raise serializers.ValidationError(
                "You can add up to 10 skills only."
    )

        for skill in skills:
            skill = skill.strip()

            if not skill:
                continue

            if skill.isdigit():
                raise serializers.ValidationError(
                    "Skills cannot contain only numbers."
                )

            cleaned_skills.append(skill)

        return cleaned_skills
    



class CandidateSerializer(serializers.ModelSerializer):
    """
    Serializer for User model that includes nested CandidateProfileSerializer
    and calculates profile completion percentage.
    """
    profile = CandidateProfileSerializer(source='candidate', required=False)
    completion_percentage = serializers.SerializerMethodField()
    email = serializers.EmailField(read_only=True)
    
    class Meta:
        model = User
        fields = ["first_name", "last_name", "email", "profile", "completion_percentage"]
    

    def get_completion_percentage(self, user):
        profile = getattr(user, "candidate", None)
        fields = [
            user.first_name,
            user.last_name,
            user.email,
        ]
        profile_fields = CANDIDATE_PROFILE_FIELDS
        if profile:
            fields.extend([getattr(profile, field) for field in profile_fields])
        else:
            fields.extend([None] * len(profile_fields)) 
        
        completed = sum(1 for field in fields if field)
        total = len(fields)
        return int((completed/total) * 100) if total > 0 else 0

    
    def update(self, user, validated_data):
        profile_data = validated_data.pop('candidate', {})

        # Save User model data
        for attr, value in validated_data.items():
            setattr(user, attr, value)
        user.save()

        profile, created = Candidate.objects.get_or_create(user=user)
        # save Candidate model data
        if profile_data:
            for attr, value in profile_data.items():
                setattr(profile, attr, value)
            profile.save()     
        return user


class JobAIPromptSerializer(serializers.ModelSerializer):
    skills_required = serializers.SerializerMethodField()
    responsibilities = serializers.SerializerMethodField()
    
    class Meta:
        model = Job
        fields = [
            "title",
            "description",
            "skills_required",
            "responsibilities",
            "experience_required",
        ]


    def get_skills_required(self, obj):
        skill_list = obj.skills_required
        if isinstance(skill_list, list):
            return ", ".join(skill_list)
        return skill_list or "Not Specified"

    def get_responsibilities(self, obj):
        responsibilities_list = obj.responsibilities
        if isinstance(responsibilities_list, list):
            return "\n-" + "\n-".join(responsibilities_list)
        return responsibilities_list or "Not Specified"


class ResumeJobRequestSerializer(serializers.Serializer):
    """Validate job_id alongside either a saved resume_id or an uploaded resume file."""

    job_id = serializers.IntegerField(min_value=1)
    resume_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    resume_file = serializers.FileField(
        required=False, allow_null=True, allow_empty_file=False
    )
    file = serializers.FileField(
        required=False, allow_null=True, allow_empty_file=False
    )

    @staticmethod
    def _normalize_multipart_data(data):
        """Convert QueryDict/mapping inputs to a mutable dict for FormData compatibility."""
        if isinstance(data, QueryDict):
            normalized = data.dict()
        elif isinstance(data, Mapping):
            normalized = dict(data)
        else:
            return data

        if normalized.get("resume_id") == "":
            normalized["resume_id"] = None

        return normalized

    def to_internal_value(self, data):
        return super().to_internal_value(self._normalize_multipart_data(data))

    def validate(self, attrs):
        resume_id = attrs.get("resume_id")
        resume_file = attrs.get("resume_file")
        file_obj = attrs.get("file")

        if resume_file and file_obj:
            raise serializers.ValidationError(
                "Provide only one uploaded file using either 'resume_file' or 'file'."
            )

        uploaded_file = resume_file or file_obj
        if bool(resume_id) == bool(uploaded_file):
            raise serializers.ValidationError(
                "Provide either 'resume_id' or 'resume_file'."
            )

        attrs["uploaded_file"] = uploaded_file
        return attrs


class GenerateCoverLetterRequestSerializer(ResumeJobRequestSerializer):
    pass


class AssistantHistoryMessageSerializer(serializers.Serializer):
    role = serializers.ChoiceField(choices=["user", "assistant"])
    content = serializers.CharField(max_length=4000)


class CoverLetterAssistantSerializer(ResumeJobRequestSerializer):
    current_cover_letter = serializers.CharField(
        required=False,
        default="",
        allow_blank=True,
        max_length=15000,
        trim_whitespace=False,
    )

    message = serializers.CharField(max_length=2000)
    history = AssistantHistoryMessageSerializer(
        many=True,
        required=False,
        default=list,
        max_length=10,
    )

    def to_internal_value(self, data):
        normalized = self._normalize_multipart_data(data)
        if isinstance(normalized, dict) and isinstance(normalized.get("history"), str):
            raw_history = normalized["history"].strip()
            if not raw_history:
                normalized["history"] = []
            else:
                try:
                    normalized["history"] = json.loads(raw_history)
                except json.JSONDecodeError as exc:
                    raise serializers.ValidationError(
                        {"history": "Invalid JSON format for history."}
                    ) from exc

        return super().to_internal_value(normalized)