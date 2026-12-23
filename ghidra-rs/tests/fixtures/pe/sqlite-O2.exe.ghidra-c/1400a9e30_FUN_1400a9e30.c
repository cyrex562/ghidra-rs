
void FUN_1400a9e30(ulonglong *param_1,byte *param_2,uint param_3,uint param_4)

{
  int iVar1;
  longlong lVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  byte *pbVar7;
  undefined1 uVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  int iVar12;
  
  uVar6 = (ulonglong)param_3;
  if (param_2 != (byte *)0x0) {
    bVar3 = *param_2;
    if (bVar3 == 0xaf) {
      bVar3 = param_2[2];
    }
    pbVar7 = param_2;
    if (bVar3 != 0xb0) {
      if (bVar3 != 0x89) goto LAB_1400a9e7e;
      pbVar7 = *(byte **)(param_2 + 0x20);
    }
    if (1 < **(int **)(pbVar7 + 0x20)) {
      if ((param_2[5] & 8) == 0) {
        if (param_4 == 0) {
          return;
        }
        lVar9 = *(longlong *)(param_2 + 0x20);
        lVar11 = 0;
        do {
          iVar12 = (int)uVar6;
          if (param_1[2] != 0) {
            pbVar7 = *(byte **)(lVar9 + 8 + lVar11);
            uVar6 = FUN_140074a40(param_1,pbVar7,uVar6);
            iVar4 = (int)uVar6;
            if (iVar12 != iVar4) {
              if ((pbVar7 == (byte *)0x0) || (uVar8 = 0x4e, (pbVar7[6] & 0x20) == 0)) {
                uVar8 = 0x4f;
              }
              uVar6 = param_1[2];
              iVar1 = *(int *)(uVar6 + 0x98);
              lVar10 = (longlong)iVar1;
              if (iVar1 < *(int *)(uVar6 + 0x9c)) {
                *(int *)(uVar6 + 0x98) = iVar1 + 1;
                lVar2 = *(longlong *)(uVar6 + 0x90);
                *(undefined1 *)(lVar2 + lVar10 * 0x18) = uVar8;
                *(undefined2 *)(lVar2 + 2 + lVar10 * 0x18) = 0;
                *(int *)(lVar2 + 4 + lVar10 * 0x18) = iVar4;
                *(int *)(lVar2 + 8 + lVar10 * 0x18) = iVar12;
                *(undefined4 *)(lVar2 + 0xc + lVar10 * 0x18) = 0;
                *(undefined8 *)(lVar2 + 0x10 + lVar10 * 0x18) = 0;
                *(undefined1 *)(lVar2 + 1 + lVar10 * 0x18) = 0;
              }
              else {
                FUN_1400535b0(uVar6,uVar8,iVar4,iVar12,0);
              }
            }
          }
          uVar6 = (ulonglong)(iVar12 + 1);
          lVar11 = lVar11 + 0x20;
        } while ((ulonglong)param_4 * 0x20 != lVar11);
        return;
      }
      uVar6 = param_1[2];
      uVar5 = FUN_140078d80((longlong *)param_1,(char *)param_2);
      iVar12 = param_4 - 1;
      iVar4 = *(int *)(uVar6 + 0x98);
      lVar9 = (longlong)iVar4;
      if (iVar4 < *(int *)(uVar6 + 0x9c)) {
        *(int *)(uVar6 + 0x98) = iVar4 + 1;
        lVar11 = *(longlong *)(uVar6 + 0x90);
        *(undefined4 *)(lVar11 + lVar9 * 0x18) = 0x4e;
        *(uint *)(lVar11 + 4 + lVar9 * 0x18) = uVar5;
        *(uint *)(lVar11 + 8 + lVar9 * 0x18) = param_3;
        *(int *)(lVar11 + 0xc + lVar9 * 0x18) = iVar12;
        *(undefined8 *)(lVar11 + 0x10 + lVar9 * 0x18) = 0;
        return;
      }
      uVar8 = 0x4e;
      goto LAB_1400aa065;
    }
  }
LAB_1400a9e7e:
  if (param_1[2] == 0) {
    return;
  }
  uVar6 = FUN_140074a40(param_1,param_2,uVar6);
  uVar5 = (uint)uVar6;
  if (uVar5 == param_3) {
    return;
  }
  if ((param_2 == (byte *)0x0) || (uVar8 = 0x4e, (param_2[6] & 0x20) == 0)) {
    uVar8 = 0x4f;
  }
  uVar6 = param_1[2];
  iVar12 = *(int *)(uVar6 + 0x98);
  lVar9 = (longlong)iVar12;
  if (iVar12 < *(int *)(uVar6 + 0x9c)) {
    *(int *)(uVar6 + 0x98) = iVar12 + 1;
    lVar11 = *(longlong *)(uVar6 + 0x90);
    *(undefined1 *)(lVar11 + lVar9 * 0x18) = uVar8;
    *(undefined2 *)(lVar11 + 2 + lVar9 * 0x18) = 0;
    *(uint *)(lVar11 + 4 + lVar9 * 0x18) = uVar5;
    *(uint *)(lVar11 + 8 + lVar9 * 0x18) = param_3;
    *(undefined4 *)(lVar11 + 0xc + lVar9 * 0x18) = 0;
    *(undefined8 *)(lVar11 + 0x10 + lVar9 * 0x18) = 0;
    *(undefined1 *)(lVar11 + 1 + lVar9 * 0x18) = 0;
    return;
  }
  iVar12 = 0;
LAB_1400aa065:
  FUN_1400535b0(uVar6,uVar8,uVar5,param_3,iVar12);
  return;
}

