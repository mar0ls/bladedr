-- Whether a verdict was recorded without the model's priority on screen. Only
-- blind verdicts can measure model agreement without the model grading a queue it
-- ordered; existing verdicts default to false because their provenance is unknown.
ALTER TABLE observations ADD COLUMN verdict_blind boolean NOT NULL DEFAULT false;
