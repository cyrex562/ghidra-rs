
float __cdecl add_f32(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  float10 in_ST0;
  uint in_XMM0_Da;
  uint in_XMM1_Da;
  
  uVar2 = in_XMM0_Da & 0x7fffffff;
  uVar3 = in_XMM1_Da & 0x7fffffff;
  if ((!(uVar3 + 0x80800000 < 0x80800001 || uVar2 + 0x80800000 < 0x80800001)) ||
     ((((uVar2 < 0x7f800001 && (uVar3 < 0x7f800001)) && (uVar2 != 0x7f800000)) &&
      (((uVar3 != 0x7f800000 && (uVar2 != 0)) && (uVar3 != 0)))))) {
    uVar5 = in_XMM1_Da;
    uVar4 = in_XMM0_Da;
    if (uVar2 < uVar3) {
      uVar5 = in_XMM0_Da;
      uVar4 = in_XMM1_Da;
    }
    uVar2 = uVar4 & 0x7fffff;
    uVar3 = uVar4 >> 0x17 & 0xff;
    uVar4 = uVar5 >> 0x17 & 0xff;
    if (uVar3 == 0) {
      uVar3 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar3 == 0; uVar3 = uVar3 - 1) {
        }
      }
      uVar6 = 0x3f;
      if (uVar2 != 0) {
        uVar6 = uVar3;
      }
      uVar3 = (uVar6 ^ 0x1f) + 0x38 & 0x3f;
      uVar2 = uVar2 << ((byte)uVar3 & 0x1f);
      uVar3 = 1 - uVar3;
    }
    uVar6 = uVar5 & 0x7fffff;
    if (uVar4 == 0) {
      uVar6 = uVar5 & 0x7fffff;
      uVar4 = 0x1f;
      if (uVar6 != 0) {
        for (; uVar6 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar5 = 0x3f;
      if (uVar6 != 0) {
        uVar5 = uVar4;
      }
      uVar4 = (uVar5 ^ 0x1f) + 0x38 & 0x3f;
      uVar6 = uVar6 << ((byte)uVar4 & 0x1f);
      uVar4 = 1 - uVar4;
    }
    uVar5 = uVar6 << 3 | 0x4000000;
    uVar3 = uVar3 - uVar4;
    uVar4 = uVar5;
    if ((uVar3 != 0) && (uVar4 = 1, uVar3 < 0x20)) {
      uVar4 = uVar5 >> ((byte)uVar3 & 0x1f) | (uint)(uVar5 << (-(byte)uVar3 & 0x1f) != 0);
    }
    if (((((int)(in_XMM1_Da ^ in_XMM0_Da) < 0) &&
         (uVar4 = (uVar2 << 3 | 0x4000000) - uVar4, uVar4 != 0)) && (uVar4 < 0x4000000)) &&
       (iVar1 = 0x1f, uVar4 != 0)) {
      for (; uVar4 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
  }
  return (float)in_ST0;
}

