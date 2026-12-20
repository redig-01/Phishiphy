# Exports trained classifier (MiniLM/BERT or DistilBERT) to dynamic-batch INT8 ONNX and smoke-tests it

import gc
import os
import time
import numpy as np
import onnxruntime as ort
import torch
from onnxruntime.quantization import quantize_dynamic, QuantType
from transformers import AutoTokenizer, AutoModelForSequenceClassification


def convertModel():
    onnxDir = "../extension/model-chrome/onnx"
    rawOnnxPath = f"{onnxDir}/model.onnx"
    quantOnnxPath = f"{onnxDir}/model_quantized.onnx"
    modelOutDir = "../extension/model-chrome"

    os.makedirs(onnxDir, exist_ok=True)
    tunedModel = AutoModelForSequenceClassification.from_pretrained("trained-model")
    tunedModel.eval()
    tokenizer = AutoTokenizer.from_pretrained("trained-model")
    sampleInput = tokenizer("test email", return_tensors="pt")

    useTokenTypes = "token_type_ids" in sampleInput
    if useTokenTypes:
        dummyArgs = (sampleInput["input_ids"], sampleInput["attention_mask"], sampleInput["token_type_ids"])
        inputNames = ["input_ids", "attention_mask", "token_type_ids"]
        dynamicAxes = {
            "input_ids": {0: "batch", 1: "length"},
            "attention_mask": {0: "batch", 1: "length"},
            "token_type_ids": {0: "batch", 1: "length"},
            "logits": {0: "batch"},
        }
    else:
        dummyArgs = (sampleInput["input_ids"], sampleInput["attention_mask"])
        inputNames = ["input_ids", "attention_mask"]
        dynamicAxes = {
            "input_ids": {0: "batch", 1: "length"},
            "attention_mask": {0: "batch", 1: "length"},
            "logits": {0: "batch"},
        }

    torch.onnx.export(
        tunedModel,
        dummyArgs,
        rawOnnxPath,
        input_names=inputNames,
        output_names=["logits"],
        dynamic_axes=dynamicAxes,
        dynamo=False,
    )

    quantize_dynamic(rawOnnxPath, quantOnnxPath, weight_type=QuantType.QUInt8)

    # remove the large FP32 intermediate model (retry briefly for Windows AV/handle release)
    gc.collect()
    if os.path.exists(rawOnnxPath):
        for attempt in range(5):
            try:
                os.remove(rawOnnxPath)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(1.0)

    tokenizer.save_pretrained(modelOutDir)
    tunedModel.config.save_pretrained(modelOutDir)

    # smoke-test the quantized ONNX model with ONNX Runtime on CPU
    session = ort.InferenceSession(quantOnnxPath, providers=["CPUExecutionProvider"])
    sessionInputNames = {inp.name for inp in session.get_inputs()}
    ortInputs = {
        "input_ids": sampleInput["input_ids"].numpy().astype(np.int64),
        "attention_mask": sampleInput["attention_mask"].numpy().astype(np.int64),
    }
    if "token_type_ids" in sessionInputNames:
        ortInputs["token_type_ids"] = sampleInput["token_type_ids"].numpy().astype(np.int64)

    ortLogits = session.run(["logits"], ortInputs)[0]
    assert ortLogits.shape == (1, 2), f"Unexpected ONNX output shape: {ortLogits.shape}"
    assert np.all(np.isfinite(ortLogits)), f"Non-finite ONNX logits: {ortLogits}"

    sizeMb = os.path.getsize(quantOnnxPath) / (1024 * 1024)
    print(f"model conversion complete: {quantOnnxPath} ({sizeMb:.2f} MB), inputs={sorted(sessionInputNames)}, sample logits={ortLogits.tolist()}")


if __name__ == "__main__":
    convertModel()
