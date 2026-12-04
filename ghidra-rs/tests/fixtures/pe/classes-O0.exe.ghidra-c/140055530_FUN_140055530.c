
ulonglong FUN_140055530(longlong param_1,int *param_2)

{
  longlong lVar1;
  int iVar2;
  char cVar3;
  uint uVar4;
  byte bVar5;
  ulonglong uVar6;
  longlong lVar7;
  uint uVar8;
  uint uVar9;
  
  iVar2 = *(int *)(param_1 + 0x14);
  lVar7 = (longlong)iVar2;
  lVar1 = param_1 + lVar7 * 4;
  uVar6 = param_1 + lVar7 * 4 + 0x14;
  uVar8 = *(uint *)(param_1 + 0x14 + lVar7 * 4);
  uVar4 = 0x1f;
  if (uVar8 != 0) {
    for (; uVar8 >> uVar4 == 0; uVar4 = uVar4 - 1) {
    }
  }
  uVar4 = uVar4 ^ 0x1f;
  *param_2 = 0x20 - uVar4;
  cVar3 = (char)uVar4;
  if (uVar8 < 0x200000) {
    uVar9 = 0;
    if (1 < iVar2) {
      uVar9 = *(uint *)(lVar1 + 0x10);
      uVar6 = lVar1 + 0x10;
    }
    if (uVar4 - 0xb != 0) {
      bVar5 = (byte)(uVar4 - 0xb);
      uVar4 = 0;
      if (param_1 + 0x18U < uVar6) {
        uVar4 = *(uint *)(uVar6 - 4);
      }
      uVar8 = uVar8 << (bVar5 & 0x1f) | uVar9 >> (0x2bU - cVar3 & 0x1f);
      uVar9 = uVar9 << (bVar5 & 0x1f) | uVar4 >> (0x2bU - cVar3 & 0x1f);
    }
  }
  else {
    uVar4 = 0;
    if (param_1 + 0x18U < uVar6) {
      uVar4 = *(uint *)(lVar1 + 0x10);
    }
    uVar9 = uVar4 >> (0xbU - cVar3 & 0x1f) | uVar8 << (cVar3 + 0x15U & 0x1f);
    uVar8 = uVar8 >> (0xbU - cVar3 & 0x1f);
  }
  return CONCAT44(uVar8,uVar9) | 0x3ff0000000000000;
}

