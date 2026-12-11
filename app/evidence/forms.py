from datetime import datetime

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import HiddenField, SelectField, StringField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Regexp, ValidationError

from ..timeutil import utcnow
from .models import ALGORITHMS, HEX_LENGTH


class EvidenceForm(FlaskForm):
    description = StringField("Item description", validators=[DataRequired(), Length(min=3, max=300)])
    imaging_tool = StringField("Imaging tool & version", validators=[DataRequired(), Length(max=120)])
    acquisition_algorithm = SelectField("Hash algorithm",
                                        choices=[SelectChoice(k, v) for k, v in ALGORITHMS.items()])
    acquisition_hash = StringField("Acquisition hash (from imaging log)", validators=[
        DataRequired(), Regexp(r"^\s*[0-9a-fA-F]{32,64}\s*$", message="Enter the hash as hexadecimal.")])
    acquired_at = StringField("Acquired at (UTC)", validators=[DataRequired()])
    client_sha256 = HiddenField(validators=[
        DataRequired(message="Your browser didn't finish hashing the file. Wait for the SHA-256 to appear."),
        Regexp(r"^[0-9a-f]{64}$")])
    file = FileField("Working copy", validators=[FileRequired()])

    def validate_acquisition_hash(self, field):
        expected = HEX_LENGTH.get(self.acquisition_algorithm.data)
        if expected and len(field.data.strip()) != expected:
            raise ValidationError(f"A {ALGORITHMS[self.acquisition_algorithm.data]} hash has {expected} hex characters.")

    def validate_acquired_at(self, field):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"):
            try:
                value = datetime.strptime(field.data.strip(), fmt)
            except ValueError:
                continue
            if value > utcnow():
                raise ValidationError("Acquisition time can't be in the future.")
            field.parsed = value
            return
        raise ValidationError("Use the format YYYY-MM-DD HH:MM:SS (UTC).")
