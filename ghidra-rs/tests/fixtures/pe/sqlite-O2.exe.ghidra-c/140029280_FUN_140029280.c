
void FUN_140029280(longlong param_1,byte *param_2,ulonglong *param_3)

{
  byte bVar1;
  uint uVar2;
  undefined2 uVar3;
  uint uVar4;
  byte *pbVar5;
  byte *pbVar6;
  ulonglong uVar7;
  longlong lVar8;
  
  bVar1 = *param_2;
  uVar2 = (uint)bVar1;
  if ((char)bVar1 < '\0') {
    uVar2 = param_2[1] & 0x7f | (bVar1 & 0x7f) << 7;
    lVar8 = 1;
    if ((char)param_2[1] < '\0') {
      uVar2 = param_2[2] & 0x7f | uVar2 << 7;
      lVar8 = 2;
      if ((char)param_2[2] < '\0') {
        uVar2 = param_2[3] & 0x7f | uVar2 << 7;
        lVar8 = 3;
        if ((char)param_2[3] < '\0') {
          uVar2 = param_2[4] & 0x7f | uVar2 << 7;
          lVar8 = 4;
          if ((char)param_2[4] < '\0') {
            uVar2 = param_2[5] & 0x7f | uVar2 << 7;
            lVar8 = 5;
            if ((char)param_2[5] < '\0') {
              uVar2 = param_2[6] & 0x7f | uVar2 << 7;
              lVar8 = 6;
              if ((char)param_2[6] < '\0') {
                uVar2 = param_2[7] & 0x7f | uVar2 << 7;
                lVar8 = 7;
                if ((char)param_2[7] < '\0') {
                  uVar2 = uVar2 << 7 | param_2[8] & 0x7f;
                  lVar8 = 8;
                }
              }
            }
          }
        }
      }
    }
    pbVar5 = param_2 + lVar8;
  }
  else {
    pbVar5 = param_2;
  }
  bVar1 = pbVar5[1];
  uVar7 = (ulonglong)bVar1;
  if ((char)bVar1 < '\0') {
    uVar4 = pbVar5[2] & 0x7f | (bVar1 & 0x7f) << 7;
    uVar7 = (ulonglong)uVar4;
    lVar8 = 2;
    if ((char)pbVar5[2] < '\0') {
      uVar4 = pbVar5[3] & 0x7f | uVar4 << 7;
      uVar7 = (ulonglong)uVar4;
      lVar8 = 3;
      if ((char)pbVar5[3] < '\0') {
        uVar7 = (ulonglong)(pbVar5[4] & 0x7f | uVar4 << 7);
        lVar8 = 4;
        if ((char)pbVar5[4] < '\0') {
          uVar7 = (ulonglong)(pbVar5[5] & 0x7f) | uVar7 << 7;
          lVar8 = 5;
          if ((char)pbVar5[5] < '\0') {
            uVar7 = (ulonglong)(pbVar5[6] & 0x7f) | uVar7 << 7;
            lVar8 = 6;
            if ((char)pbVar5[6] < '\0') {
              uVar7 = (ulonglong)(pbVar5[7] & 0x7f) | uVar7 << 7;
              lVar8 = 7;
              if ((char)pbVar5[7] < '\0') {
                uVar7 = (ulonglong)(pbVar5[8] & 0x7f) | uVar7 << 7;
                lVar8 = 8;
                if ((char)pbVar5[8] < '\0') {
                  pbVar6 = pbVar5 + 9;
                  uVar7 = uVar7 << 8 | (ulonglong)pbVar5[9];
                  goto LAB_14002949a;
                }
              }
            }
          }
        }
      }
    }
    pbVar6 = pbVar5 + lVar8;
  }
  else {
    pbVar6 = pbVar5 + 1;
  }
LAB_14002949a:
  *param_3 = uVar7;
  *(uint *)(param_3 + 2) = uVar2;
  param_3[1] = (ulonglong)(pbVar6 + 1);
  if (*(ushort *)(param_1 + 0xe) < uVar2) {
    FUN_1400296d0(param_1,(short)param_2,(longlong)param_3);
    return;
  }
  uVar4 = ((int)(pbVar6 + 1) - (int)param_2) + uVar2;
  uVar3 = 4;
  if ((uVar4 & 0xfffc) != 0) {
    uVar3 = (short)uVar4;
  }
  *(undefined2 *)((longlong)param_3 + 0x16) = uVar3;
  *(short *)((longlong)param_3 + 0x14) = (short)uVar2;
  return;
}

