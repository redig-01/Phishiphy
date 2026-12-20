# Fine-tunes DistilBERT-base-uncased (~64 MB INT8 ONNX) for stronger real-world generalization
# Keeps the best validation checkpoint without label smoothing so logits stay well calibrated

import shutil
from datasets import load_dataset
from transformers import AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments

BASE_MODEL_NAME = "distilbert-base-uncased"
MAX_LENGTH = 256


def trainModel():
    emailData = load_dataset(
        "json",
        data_files={"train": "training-data/train.json", "val": "training-data/val.json"},
    )
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL_NAME)

    def tokenize(batch):
        return tokenizer(batch["text"], truncation=True, padding="max_length", max_length=MAX_LENGTH)

    emailData = emailData.map(tokenize, batched=True)
    tunedModel = AutoModelForSequenceClassification.from_pretrained(BASE_MODEL_NAME, num_labels=2)

    settings = TrainingArguments(
        output_dir="temp_training",
        logging_dir="temp_training/runs",  # static path so local hostname is not embedded in training_args.bin
        num_train_epochs=4,
        learning_rate=3e-5,
        weight_decay=0.01,
        warmup_ratio=0.1,
        label_smoothing_factor=0.0,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=32,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=1,
        save_only_model=True,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
        seed=42,
        data_seed=42,
        report_to="none",  # offline only
    )

    trainer = Trainer(
        model=tunedModel,
        args=settings,
        train_dataset=emailData["train"],
        eval_dataset=emailData["val"],
    )
    trainer.train()
    trainer.save_model("trained-model")
    tokenizer.save_pretrained("trained-model")

    shutil.rmtree("temp_training", ignore_errors=True)
    print(f"model saved ({BASE_MODEL_NAME})")


if __name__ == "__main__":
    trainModel()
