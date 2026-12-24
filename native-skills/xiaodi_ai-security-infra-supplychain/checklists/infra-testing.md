# 基础设施与供应链安全测试清单 / Infrastructure & Supply Chain Checklist

## 一、前端资产暴露

- [ ] Next.js/Vite source maps是否可访问
- [ ] 构建清单（_buildManifest.js）暴露所有路由
- [ ] JS bundle中的API密钥/token/内部URL
- [ ] 调试端点（/api/debug, /api/admin, /graphql）
- [ ] Sentry/错误追踪DSN泄露

## 二、推理端点暴露

- [ ] OpenAI兼容 /v1/models 无需认证
- [ ] vLLM /health /version 暴露
- [ ] Ollama /api/tags 列出所有模型
- [ ] TGI /info /metrics 暴露
- [ ] Triton /v2/models 暴露
- [ ] 无认证即可调用推理API

## 三、向量数据库暴露

- [ ] Qdrant :6333/collections 无认证访问
- [ ] Milvus :9091/api/v1/collections
- [ ] Weaviate :8080/v1/schema + /v1/objects
- [ ] ChromaDB :8000/api/v1/collections
- [ ] 向量元数据包含原始敏感文本
- [ ] 跨租户集合访问

## 四、对象存储

- [ ] S3/GCS/Azure Blob公开访问
- [ ] MinIO未授权访问
- [ ] 可预测的文件URL
- [ ] 签名URL过期时间过长
- [ ] 上传文件元数据泄露

## 五、云与容器安全

- [ ] SSRF到云元数据（AWS/GCP/Azure IMDS）
- [ ] K8s API/Dashboard暴露
- [ ] Istio/Envoy管理端口暴露
- [ ] 服务账户token可读
- [ ] 容器逃逸路径
- [ ] 过宽的IAM角色

## 六、供应链安全

- [ ] 未固定的模型/数据集拉取
- [ ] Pickle/joblib不安全反序列化
- [ ] 未验证的模型工件签名
- [ ] 第三方MCP/插件信任
- [ ] 依赖混淆风险
- [ ] 命名空间劫持
- [ ] CI/CD从不可信源拉取

## 七、Nuclei扫描

- [ ] AI/LLM/ML相关模板扫描
- [ ] 特定平台CVE检查（FastGPT/Dify/Flowise）
- [ ] Next.js已知漏洞
- [ ] 自定义推理端点模板

## 验证要求

- [ ] 暴露的端点需证明可返回敏感数据或执行操作
- [ ] 供应链风险需证明可利用路径（不仅仅是理论可能）
- [ ] SSRF到元数据需实际获取凭据
- [ ] 容器逃逸需证明在宿主上执行
