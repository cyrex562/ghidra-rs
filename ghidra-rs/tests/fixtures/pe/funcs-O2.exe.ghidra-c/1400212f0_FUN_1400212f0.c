
ulonglong FUN_1400212f0(ulonglong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  char cVar3;
  ulonglong uVar4;
  byte bVar5;
  byte bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  uVar8 = *param_1;
  uVar9 = param_1[1];
  if (uVar8 == 0 && uVar9 == 0) {
    return 0;
  }
  uVar4 = (longlong)uVar9 >> 0x3f;
  uVar7 = (uVar8 ^ uVar4) - uVar4;
  uVar4 = ((uVar9 ^ uVar4) - uVar4) - (ulonglong)((uVar8 ^ uVar4) < uVar4);
  lVar1 = 0x3f;
  if (uVar4 != 0) {
    for (; uVar4 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  lVar2 = 0x3f;
  if (uVar7 != 0) {
    for (; uVar7 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  bVar5 = (byte)lVar2 ^ 0x3f | 0x40;
  if (uVar4 != 0) {
    bVar5 = (byte)lVar1 ^ 0x3f;
  }
  if ((bVar5 ^ 0x7f) < 0x71) {
    bVar5 = 0x70 - (bVar5 ^ 0x7f);
    uVar8 = 0;
    if ((bVar5 & 0x40) == 0) {
      uVar8 = uVar7 << (bVar5 & 0x3f);
    }
  }
  else {
    cVar3 = '\0';
    for (; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x8000000000000000) {
      cVar3 = cVar3 + '\x01';
    }
    bVar6 = cVar3 + 0x40;
    lVar1 = 0;
    if (uVar8 != 0) {
      for (; (uVar8 >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
      }
    }
    if (uVar8 != 0) {
      bVar6 = (byte)lVar1;
    }
    bVar5 = 0xe - bVar5;
    uVar8 = uVar7 >> (bVar5 & 0x3f) | uVar4 << 0x40 - (bVar5 & 0x3f);
    uVar4 = uVar4 >> (bVar5 & 0x3f);
    if ((bVar5 & 0x40) == 0) {
      uVar9 = uVar4;
    }
    else {
      uVar9 = 0;
      uVar8 = uVar4;
    }
    uVar8 = ~(ulonglong)(bVar6 == (bVar5 & 0x7f)) &
            (uVar8 + 1 >> 1 | uVar9 + (0xfffffffffffffffe < uVar8) << 0x3f);
  }
  return uVar8;
}

