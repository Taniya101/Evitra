from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, TextAreaField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Optional

from .models import CATEGORIES, PRIORITIES


class CaseForm(FlaskForm):
    title = StringField("Title", validators=[DataRequired(), Length(min=4, max=200)])
    category = SelectField("Category", choices=[SelectChoice(k, v) for k, v in CATEGORIES.items()],
                           validators=[DataRequired()])
    priority = SelectField("Priority", choices=[SelectChoice(k, v) for k, v in PRIORITIES.items()],
                           validators=[DataRequired()])
    external_ref = StringField("External reference (FIR / complaint no.)", validators=[Optional(), Length(max=100)])
    description = TextAreaField("Request details", validators=[Optional(), Length(max=5000)])


class AssignForm(FlaskForm):
    examiner = SelectField("Examiner", coerce=int, validators=[DataRequired()])
    reviewer = SelectField("Technical reviewer", coerce=int, validators=[DataRequired()])


class TransitionForm(FlaskForm):
    reason = TextAreaField("Reason", validators=[Optional(), Length(max=2000)])
