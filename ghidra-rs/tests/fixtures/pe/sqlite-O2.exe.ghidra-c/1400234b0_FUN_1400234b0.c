
int FUN_1400234b0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  longlong lVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  longlong lVar6;
  longlong local_40;
  
  if ((*(longlong *)param_1[9] != 0) ||
     (iVar4 = (**(code **)(*param_1 + 0x28))
                        (*param_1,0,(longlong *)param_1[9],
                         *(uint *)((longlong)param_1 + 0xb4) & 0x1087f61 | 0x1e,0), iVar4 == 0)) {
    uVar3 = *(uint *)(param_1 + 4);
    if ((*(uint *)((longlong)param_1 + 0x2c) < uVar3) &&
       ((*(longlong *)(param_2 + 0x20) != 0 ||
        (*(uint *)((longlong)param_1 + 0x2c) < *(uint *)(param_2 + 0x30))))) {
      local_40 = param_1[0x18] * (ulonglong)uVar3;
      lVar1 = *(longlong *)param_1[9];
      if (lVar1 != 0) {
        (**(code **)(lVar1 + 0x50))((longlong *)param_1[9],5,&local_40);
        uVar3 = *(uint *)(param_1 + 4);
      }
      *(uint *)((longlong)param_1 + 0x2c) = uVar3;
    }
    if (param_2 == 0) {
      iVar4 = 0;
    }
    else {
      do {
        uVar3 = *(uint *)(param_2 + 0x30);
        iVar4 = 0;
        if ((uVar3 <= *(uint *)(param_1 + 4)) && ((*(byte *)(param_2 + 0x34) & 0x10) == 0)) {
          lVar1 = param_1[0x18];
          lVar6 = lVar1;
          if (uVar3 == 1) {
            uVar5 = *(uint *)(*(longlong *)(param_2 + 0x28) + 0x88);
            uVar5 = (uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 | uVar5 << 0x18
                    ) + 1;
            uVar5 = uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 |
                    uVar5 * 0x1000000;
            *(uint *)(*(longlong *)(param_2 + 8) + 0x18) = uVar5;
            *(uint *)(*(longlong *)(param_2 + 8) + 0x5c) = uVar5;
            *(undefined4 *)(*(longlong *)(param_2 + 8) + 0x60) = 0x48572e00;
            lVar6 = param_1[0x18];
          }
          lVar2 = *(longlong *)(param_2 + 8);
          iVar4 = (**(code **)(*(longlong *)param_1[9] + 0x18))
                            ((longlong *)param_1[9],lVar2,lVar6,lVar1 * (ulonglong)(uVar3 - 1));
          if (uVar3 == 1) {
            lVar1 = *(longlong *)(lVar2 + 0x20);
            param_1[0x11] = *(longlong *)(lVar2 + 0x18);
            param_1[0x12] = lVar1;
          }
          if (*(uint *)(param_1 + 5) < uVar3) {
            *(uint *)(param_1 + 5) = uVar3;
          }
          *(int *)(param_1 + 0x1f) = (int)param_1[0x1f] + 1;
          if (param_1[0xe] != 0) {
            FUN_140025c40(param_1[0xe],uVar3,*(longlong *)(param_2 + 8));
          }
        }
      } while ((iVar4 == 0) && (param_2 = *(longlong *)(param_2 + 0x20), param_2 != 0));
    }
  }
  return iVar4;
}

