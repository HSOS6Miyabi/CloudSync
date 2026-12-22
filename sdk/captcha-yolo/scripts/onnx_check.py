import json, hashlib, sys, time
from pathlib import Path
import onnx
root = Path(__file__).resolve().parent.parent
p = root / "models" / "nwafu-captcha-yolo.onnx"
m = onnx.load(str(p))
onnx.checker.check_model(m, full_check=True)
ops = sorted({n.op_type for n in m.graph.node})
opset = [(o.domain or "ai.onnx", o.version) for o in m.opset_import]
info = {
  "file": p.name, "bytes": p.stat().st_size,
  "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
  "onnx_checker": "PASS (onnx.checker.check_model full_check=True)",
  "onnx_version": onnx.__version__,
  "ir_version": m.ir_version,
  "opset_imports": opset,
  "producer": [m.producer_name, m.producer_version],
  "inputs": [{"name": i.name, "shape": [d.dim_value or d.dim_param for d in i.type.tensor_type.shape.dim], "elem_type": i.type.tensor_type.elem_type} for i in m.graph.input],
  "outputs": [{"name": o.name, "shape": [d.dim_value or d.dim_param for d in o.type.tensor_type.shape.dim], "elem_type": o.type.tensor_type.elem_type} for o in m.graph.output],
  "op_types": ops,
  "node_count": len(m.graph.node),
  "metadata": {x.key: x.value for x in m.metadata_props},
  "external_data": [t.name for t in m.graph.initializer if t.data_location == onnx.TensorProto.EXTERNAL],
}
print(json.dumps(info, ensure_ascii=False, indent=2))
