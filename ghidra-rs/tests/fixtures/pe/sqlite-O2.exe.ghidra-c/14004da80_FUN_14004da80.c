
undefined8 FUN_14004da80(ulonglong *param_1,int param_2,ulonglong *param_3)

{
  bool bVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  int iVar8;
  uint uVar10;
  int iVar9;
  int iVar11;
  undefined8 *local_40;
  
  uVar3 = *param_1;
  if (param_1[8] == 0) {
    uVar10 = (uint)param_1[7];
    uVar7 = (ulonglong)(int)uVar10;
    if ((uVar3 | uVar7) >> 0x20 == 0) {
      uVar5 = (uVar3 & 0xffffffff) % (ulonglong)uVar10;
    }
    else {
      uVar5 = (longlong)uVar3 % (longlong)uVar7;
    }
    if (uVar5 == 0) {
      uVar6 = param_1[1] - uVar3;
      if ((longlong)uVar7 <= (longlong)(param_1[1] - uVar3)) {
        uVar6 = uVar7;
      }
      uVar2 = (**(code **)(*(longlong *)param_1[3] + 0x10))((longlong *)param_1[3],param_1[6],uVar6)
      ;
      if ((int)uVar2 != 0) {
        return uVar2;
      }
      uVar10 = (uint)param_1[7];
    }
    iVar9 = uVar10 - (int)uVar5;
    if (iVar9 < param_2) {
      iVar11 = (int)param_1[2];
      if (iVar11 < param_2) {
        uVar3 = 0x80;
        if (0x3f < iVar11) {
          uVar3 = (longlong)iVar11 * 2;
        }
        do {
          uVar7 = uVar3;
          uVar3 = uVar7 * 2;
        } while ((longlong)uVar7 < (longlong)param_2);
        puVar4 = (undefined8 *)FUN_140002de0(param_1[4],uVar7);
        if (puVar4 == (undefined8 *)0x0) {
          return 7;
        }
        *(int *)(param_1 + 2) = (int)uVar7;
        param_1[4] = (ulonglong)puVar4;
      }
      else {
        puVar4 = (undefined8 *)param_1[4];
      }
      FUN_1400d2d90(puVar4,(undefined8 *)(uVar5 + param_1[6]),(longlong)iVar9);
      *param_1 = *param_1 + (longlong)iVar9;
      if (param_2 - iVar9 != 0 && iVar9 <= param_2) {
        iVar9 = param_2 - iVar9;
        do {
          iVar11 = (int)param_1[7];
          if (iVar9 < (int)param_1[7]) {
            iVar11 = iVar9;
          }
          uVar2 = FUN_14004da80(param_1,iVar11,(ulonglong *)&local_40);
          if ((int)uVar2 != 0) {
            return uVar2;
          }
          FUN_1400d2d90((undefined8 *)((longlong)(param_2 - iVar9) + param_1[4]),local_40,
                        (longlong)iVar11);
          iVar8 = iVar9 - iVar11;
          bVar1 = iVar11 <= iVar9;
          iVar9 = iVar8;
        } while (iVar8 != 0 && bVar1);
      }
      *param_3 = param_1[4];
    }
    else {
      *param_3 = uVar5 + param_1[6];
      *param_1 = *param_1 + (longlong)param_2;
    }
  }
  else {
    *param_3 = param_1[8] + uVar3;
    *param_1 = (longlong)param_2 + uVar3;
  }
  return 0;
}

