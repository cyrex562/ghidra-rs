
ulonglong FUN_140020be0(ulonglong param_1,ulonglong param_2)

{
  longlong lVar1;
  longlong lVar2;
  char cVar3;
  ulonglong uVar4;
  byte bVar5;
  byte bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  lVar1 = 0x3f;
  if (param_2 != 0) {
    for (; param_2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  lVar2 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  bVar5 = (byte)lVar2 ^ 0x3f | 0x40;
  if (param_2 != 0) {
    bVar5 = (byte)lVar1 ^ 0x3f;
  }
  if ((bVar5 ^ 0x7f) < 0x71) {
    bVar5 = 0x70 - (bVar5 ^ 0x7f);
    uVar4 = 0;
    if ((bVar5 & 0x40) == 0) {
      uVar4 = param_1 << (bVar5 & 0x3f);
    }
  }
  else {
    cVar3 = '\0';
    for (uVar4 = param_2; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x8000000000000000) {
      cVar3 = cVar3 + '\x01';
    }
    bVar6 = cVar3 + 0x40;
    lVar1 = 0;
    if (param_1 != 0) {
      for (; (param_1 >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
      }
    }
    if (param_1 != 0) {
      bVar6 = (byte)lVar1;
    }
    bVar5 = 0xe - bVar5;
    uVar4 = param_1 >> (bVar5 & 0x3f) | param_2 << 0x40 - (bVar5 & 0x3f);
    uVar7 = param_2 >> (bVar5 & 0x3f);
    if ((bVar5 & 0x40) == 0) {
      uVar8 = uVar7;
    }
    else {
      uVar8 = 0;
      uVar4 = uVar7;
    }
    uVar4 = ~(ulonglong)(bVar6 == (bVar5 & 0x7f)) &
            (uVar4 + 1 >> 1 | uVar8 + (0xfffffffffffffffe < uVar4) << 0x3f);
  }
  return uVar4;
}

