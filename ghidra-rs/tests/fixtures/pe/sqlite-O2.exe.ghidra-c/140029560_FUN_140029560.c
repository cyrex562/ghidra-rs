
void FUN_140029560(longlong param_1,longlong param_2,ulonglong *param_3)

{
  byte bVar1;
  uint uVar2;
  longlong lVar3;
  undefined2 uVar4;
  uint uVar5;
  longlong lVar6;
  
  lVar3 = param_2 + (ulonglong)*(byte *)(param_1 + 10);
  bVar1 = *(byte *)(param_2 + (ulonglong)*(byte *)(param_1 + 10));
  uVar5 = (uint)bVar1;
  if ((char)bVar1 < '\0') {
    uVar5 = *(byte *)(lVar3 + 1) & 0x7f | (bVar1 & 0x7f) << 7;
    lVar6 = 1;
    if ((char)*(byte *)(lVar3 + 1) < '\0') {
      uVar5 = *(byte *)(lVar3 + 2) & 0x7f | uVar5 << 7;
      lVar6 = 2;
      if ((char)*(byte *)(lVar3 + 2) < '\0') {
        uVar5 = *(byte *)(lVar3 + 3) & 0x7f | uVar5 << 7;
        lVar6 = 3;
        if ((char)*(byte *)(lVar3 + 3) < '\0') {
          uVar5 = *(byte *)(lVar3 + 4) & 0x7f | uVar5 << 7;
          lVar6 = 4;
          if ((char)*(byte *)(lVar3 + 4) < '\0') {
            uVar5 = *(byte *)(lVar3 + 5) & 0x7f | uVar5 << 7;
            lVar6 = 5;
            if ((char)*(byte *)(lVar3 + 5) < '\0') {
              uVar5 = *(byte *)(lVar3 + 6) & 0x7f | uVar5 << 7;
              lVar6 = 6;
              if ((char)*(byte *)(lVar3 + 6) < '\0') {
                uVar5 = *(byte *)(lVar3 + 7) & 0x7f | uVar5 << 7;
                lVar6 = 7;
                if ((char)*(byte *)(lVar3 + 7) < '\0') {
                  uVar5 = uVar5 << 7 | *(byte *)(lVar3 + 8) & 0x7f;
                  lVar6 = 8;
                }
              }
            }
          }
        }
      }
    }
    lVar3 = lVar3 + lVar6;
  }
  *param_3 = (ulonglong)uVar5;
  *(uint *)(param_3 + 2) = uVar5;
  param_3[1] = lVar3 + 1U;
  if (*(ushort *)(param_1 + 0xe) < uVar5) {
    FUN_1400296d0(param_1,(short)param_2,(longlong)param_3);
    return;
  }
  uVar2 = ((int)(lVar3 + 1U) - (int)param_2) + uVar5;
  uVar4 = 4;
  if ((uVar2 & 0xfffc) != 0) {
    uVar4 = (short)uVar2;
  }
  *(undefined2 *)((longlong)param_3 + 0x16) = uVar4;
  *(short *)((longlong)param_3 + 0x14) = (short)uVar5;
  return;
}

