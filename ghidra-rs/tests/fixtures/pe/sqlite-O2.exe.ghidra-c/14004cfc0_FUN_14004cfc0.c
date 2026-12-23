
ulonglong FUN_14004cfc0(longlong param_1,int *param_2)

{
  longlong *plVar1;
  longlong lVar2;
  longlong *plVar3;
  longlong lVar4;
  int iVar5;
  int iVar6;
  longlong lVar7;
  ulonglong uVar8;
  undefined4 extraout_var;
  longlong lVar9;
  int iVar10;
  longlong lVar11;
  int iVar12;
  ulonglong uVar13;
  undefined4 local_44;
  
  *(longlong *)(param_2 + 2) = param_1;
  iVar10 = *param_2;
  if (0 < (longlong)iVar10) {
    lVar11 = 0;
    do {
      lVar9 = *(longlong *)(param_2 + 6);
      plVar1 = *(longlong **)(lVar9 + 0x48 + lVar11);
      if (plVar1 != (longlong *)0x0) {
        lVar2 = *plVar1;
        plVar3 = *(longlong **)(*(longlong *)(lVar2 + 0x10) + 0x20);
        uVar8 = FUN_14004cfc0(lVar2,(int *)plVar1[1]);
        if ((int)uVar8 != 0) {
          return uVar8;
        }
        lVar4 = plVar1[3];
        lVar7 = *(longlong *)(lVar2 + 0x58);
        uVar8 = *(ulonglong *)(lVar2 + 0x60);
        if (lVar7 == 0) {
          iVar5 = FUN_14004ce30(plVar3,uVar8,(longlong *)(lVar2 + 0x58));
          *(undefined8 *)(lVar2 + 0x60) = 0;
          if (iVar5 != 0) {
            return CONCAT44(extraout_var,iVar5);
          }
          lVar7 = *(longlong *)(lVar2 + 0x58);
          uVar8 = 0;
        }
        plVar1[7] = lVar7;
        plVar1[2] = uVar8;
        *(ulonglong *)(lVar2 + 0x60) = (longlong)(int)lVar4 + uVar8;
        uVar8 = FUN_14004d570((ulonglong *)(lVar9 + lVar11));
        if ((int)uVar8 != 0) {
          return uVar8;
        }
      }
      lVar11 = lVar11 + 0x50;
    } while ((longlong)iVar10 * 0x50 != lVar11);
    iVar10 = *param_2;
    if (1 < (longlong)iVar10) {
      iVar5 = iVar10 * 2;
      uVar8 = (longlong)iVar10 + 1;
      do {
        iVar5 = iVar5 + -2;
        uVar13 = uVar8 - 1;
        if ((longlong)(*param_2 / 2) < (longlong)uVar13) {
          iVar12 = iVar5 + (*param_2 / 2) * -2;
          iVar10 = iVar12 + 1;
        }
        else {
          iVar12 = *(int *)(*(longlong *)(param_2 + 4) + -0x10 + uVar8 * 8);
          iVar10 = *(int *)(*(longlong *)(param_2 + 4) + -0xc + uVar8 * 8);
        }
        lVar11 = *(longlong *)(param_2 + 6);
        if (*(longlong *)(lVar11 + 0x18 + (longlong)iVar12 * 0x50) != 0) {
          lVar9 = (longlong)iVar10 * 0x50 + lVar11;
          if (*(longlong *)(lVar9 + 0x18) == 0) {
            iVar10 = iVar12;
          }
          else {
            lVar11 = lVar11 + (longlong)iVar12 * 0x50;
            local_44 = 0;
            iVar6 = (**(code **)(*(longlong *)(param_2 + 2) + 0x40))
                              (*(longlong *)(param_2 + 2),&local_44,*(undefined8 *)(lVar11 + 0x28),
                               *(undefined4 *)(lVar11 + 0x14),*(undefined8 *)(lVar9 + 0x28),
                               *(undefined4 *)(lVar9 + 0x14));
            if (iVar6 < 1) {
              iVar10 = iVar12;
            }
          }
        }
        *(int *)(*(longlong *)(param_2 + 4) + -8 + uVar8 * 4) = iVar10;
        uVar8 = uVar13;
      } while (2 < uVar13);
    }
  }
  return (ulonglong)*(byte *)(*(longlong *)(param_1 + 0x18) + 0x13);
}

