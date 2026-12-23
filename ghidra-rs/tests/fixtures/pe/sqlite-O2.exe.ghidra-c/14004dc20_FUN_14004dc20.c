
ulonglong FUN_14004dc20(int *param_1,uint *param_2)

{
  uint uVar1;
  longlong lVar2;
  int iVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  undefined4 local_44;
  
  lVar2 = *(longlong *)(param_1 + 2);
  uVar1 = *(uint *)(*(longlong *)(param_1 + 4) + 4);
  uVar4 = FUN_14004d570((ulonglong *)((longlong)(int)uVar1 * 0x50 + *(longlong *)(param_1 + 6)));
  if ((int)uVar4 == 0) {
    local_44 = 0;
    lVar5 = *(longlong *)(param_1 + 6);
    if ((int)(*param_1 + uVar1) < 2) {
      lVar6 = *(longlong *)(param_1 + 4);
    }
    else {
      uVar8 = *param_1 + uVar1 >> 1;
      uVar4 = ((longlong)(int)uVar1 | 1U) * 0x50 + lVar5;
      uVar7 = (ulonglong)((uVar1 & 0xfffe) * 0x50) + lVar5;
      do {
        while (*(longlong *)(uVar7 + 0x18) != 0) {
          if (*(longlong *)(uVar4 + 0x18) != 0) {
            iVar3 = (**(code **)(lVar2 + 0x40))
                              (lVar2,&local_44,*(undefined8 *)(uVar7 + 0x28),
                               *(undefined4 *)(uVar7 + 0x14),*(undefined8 *)(uVar4 + 0x28),
                               *(undefined4 *)(uVar4 + 0x14));
            if ((-1 < iVar3) && ((iVar3 != 0 || (uVar4 <= uVar7)))) {
              if (*(longlong *)(uVar7 + 0x18) != 0) {
                local_44 = 0;
              }
              break;
            }
          }
          lVar6 = *(longlong *)(param_1 + 4);
          lVar5 = *(longlong *)(param_1 + 6);
          *(int *)(lVar6 + (ulonglong)uVar8 * 4) = (int)(uVar7 - lVar5 >> 4) * -0x33333333;
          uVar4 = (longlong)*(int *)(lVar6 + (ulonglong)(uVar8 ^ 1) * 4) * 0x50 + lVar5;
          local_44 = 0;
          uVar8 = uVar8 >> 1;
          if (uVar8 == 0) goto LAB_14004dd8f;
        }
        lVar6 = *(longlong *)(param_1 + 4);
        lVar5 = *(longlong *)(param_1 + 6);
        *(int *)(lVar6 + (ulonglong)uVar8 * 4) = (int)(uVar4 - lVar5 >> 4) * -0x33333333;
        uVar7 = (longlong)*(int *)(lVar6 + (ulonglong)(uVar8 ^ 1) * 4) * 0x50 + lVar5;
        uVar8 = uVar8 >> 1;
      } while (uVar8 != 0);
    }
LAB_14004dd8f:
    *param_2 = (uint)(*(longlong *)(lVar5 + 0x18 + (longlong)*(int *)(lVar6 + 4) * 0x50) == 0);
    uVar4 = (ulonglong)*(byte *)(*(longlong *)(lVar2 + 0x18) + 0x13);
  }
  return uVar4;
}

