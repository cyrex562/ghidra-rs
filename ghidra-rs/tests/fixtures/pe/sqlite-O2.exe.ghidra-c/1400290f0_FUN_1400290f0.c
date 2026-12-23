
uint FUN_1400290f0(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  byte bVar2;
  char cVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int iVar9;
  longlong lVar10;
  bool bVar11;
  
  lVar10 = param_2 + (ulonglong)*(byte *)(param_1 + 10);
  bVar2 = *(byte *)(param_2 + (ulonglong)*(byte *)(param_1 + 10));
  uVar6 = (uint)bVar2;
  if ((char)bVar2 < '\0') {
    uVar6 = *(byte *)(lVar10 + 1) & 0x7f | (bVar2 & 0x7f) << 7;
    lVar8 = 1;
    if ((char)*(byte *)(lVar10 + 1) < '\0') {
      uVar6 = *(byte *)(lVar10 + 2) & 0x7f | uVar6 << 7;
      lVar8 = 2;
      if ((char)*(byte *)(lVar10 + 2) < '\0') {
        uVar6 = *(byte *)(lVar10 + 3) & 0x7f | uVar6 << 7;
        lVar8 = 3;
        if ((char)*(byte *)(lVar10 + 3) < '\0') {
          uVar6 = *(byte *)(lVar10 + 4) & 0x7f | uVar6 << 7;
          lVar8 = 4;
          if ((char)*(byte *)(lVar10 + 4) < '\0') {
            uVar6 = *(byte *)(lVar10 + 5) & 0x7f | uVar6 << 7;
            lVar8 = 5;
            if ((char)*(byte *)(lVar10 + 5) < '\0') {
              uVar6 = *(byte *)(lVar10 + 6) & 0x7f | uVar6 << 7;
              lVar8 = 6;
              if ((char)*(byte *)(lVar10 + 6) < '\0') {
                uVar6 = *(byte *)(lVar10 + 7) & 0x7f | uVar6 << 7;
                lVar8 = 7;
                if ((char)*(byte *)(lVar10 + 7) < '\0') {
                  uVar6 = uVar6 << 7 | *(byte *)(lVar10 + 8) & 0x7f;
                  lVar8 = 8;
                }
              }
            }
          }
        }
      }
    }
    lVar10 = lVar10 + lVar8;
    cVar3 = *(char *)(param_1 + 1);
  }
  else {
    cVar3 = *(char *)(param_1 + 1);
  }
  if (cVar3 == '\0') {
    iVar9 = (int)lVar10 + 1;
  }
  else {
    uVar7 = 1;
    do {
      uVar1 = uVar7 + 1;
      if (-1 < *(char *)(lVar10 + uVar7)) break;
      bVar11 = uVar7 < 9;
      uVar7 = uVar1;
    } while (bVar11);
    iVar9 = (int)lVar10 + (int)uVar1;
  }
  if (*(ushort *)(param_1 + 0xe) < uVar6) {
    uVar4 = *(ushort *)(param_1 + 0x10);
    uVar6 = (uVar6 - uVar4) % (*(int *)(*(longlong *)(param_1 + 0x48) + 0x38) - 4U) + (uint)uVar4;
    if (*(ushort *)(param_1 + 0xe) < uVar6) {
      uVar6 = (uint)uVar4;
    }
    return (iVar9 - (int)param_2) + uVar6 + 4;
  }
  uVar6 = uVar6 + (iVar9 - (int)param_2);
  uVar5 = 4;
  if (4 < uVar6) {
    uVar5 = uVar6;
  }
  return uVar5;
}

