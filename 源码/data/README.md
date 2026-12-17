# 特征匹配复现

在源码目录运行 make verify-bio。只需 C11 编译器、Make、gzip、shasum 和 cmp。程序校验 SHA256SUMS，解压到 build/data，再从浮点向量重算 build/distances.csv，与 results/distances.csv 逐字节比较。make reproduce 还会运行协议计时并生成报告。

## 数据来源与筛选

输入来自配套研究项目 liboqs/my_code_for_2faake 下的 expect_all_CASIA.txt 和 datasets_npy 中的五个特征文件。ORIGINAL.sha256 记录筛选前输入的摘要。每组按原始身份分组和文件顺序选取至多前五个样本，保留每个坐标的十进制原文。无照片、姓名或身份映射表。特征仍属于生物特征数据。数据使用须遵守各自的授权条件。

| 文件前缀 | 身份数 | 至少五个样本 |
|---|---:|---:|
| lfw | 423 | 422 |
| cfp | 500 | 500 |
| cmupie | 62 | 62 |
| colorferetfafb | 129 | 129 |
| facescrub | 529 | 529 |

解压后首个整数为身份数。随后每个身份依次给出向量数、维数 512、按样本顺序排列的全部坐标。tools/select_features.c 从标准输入读取原格式，输出实验子集。bio.c 跳过少于五个样本的身份，前四个向量取均值，第五个用于验证，分别与 CASIA 均值逐维比较。每组内穷举有序配对。阈值 150 时，同人接受 1560/1642，异人误接受 1/726768。

特征用于匹配统计和 LFW 注册认证功能测试。基准计时使用固定 64 字节输入。复现范围始于已提取的向量，不包括从图像训练或提取特征。
