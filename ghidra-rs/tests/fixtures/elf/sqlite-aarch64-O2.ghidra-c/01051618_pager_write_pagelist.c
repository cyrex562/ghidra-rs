
int pager_write_pagelist(long *param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long local_28;
  
  if ((*(long *)param_1[9] == 0) &&
     (iVar2 = (**(code **)(*param_1 + 0x28))
                        (*param_1,0,(long *)param_1[9],
                         *(uint *)((long)param_1 + 0xb4) & 0x1087f61 | 0x1e,0), iVar2 != 0)) {
    return iVar2;
  }
  uVar3 = *(uint *)(param_1 + 4);
  if ((*(uint *)((long)param_1 + 0x2c) < uVar3) &&
     ((*(long *)(param_2 + 0x20) != 0 ||
      (*(uint *)((long)param_1 + 0x2c) < *(uint *)(param_2 + 0x30))))) {
    local_28 = param_1[0x18] * (ulong)uVar3;
    lVar5 = *(long *)param_1[9];
    if (lVar5 != 0) {
      (**(code **)(lVar5 + 0x50))((long *)param_1[9],5,&local_28);
      uVar3 = *(uint *)(param_1 + 4);
    }
    *(uint *)((long)param_1 + 0x2c) = uVar3;
  }
  if (param_2 == 0) {
    iVar2 = 0;
  }
  else {
    do {
      uVar3 = *(uint *)(param_2 + 0x30);
      if ((*(uint *)(param_1 + 4) < uVar3) || ((*(ushort *)(param_2 + 0x34) >> 4 & 1) != 0)) {
        iVar2 = 0;
      }
      else {
        lVar4 = param_1[0x18];
        lVar5 = lVar4;
        if (uVar3 - 1 == 0) {
          uVar1 = *(uint *)(*(long *)(param_2 + 0x28) + 0x88);
          uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
          uVar1 = (uVar1 >> 0x10 | uVar1 << 0x10) + 1;
          uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
          uVar1 = uVar1 >> 0x10 | uVar1 << 0x10;
          *(uint *)(*(long *)(param_2 + 8) + 0x18) = uVar1;
          *(uint *)(*(long *)(param_2 + 8) + 0x5c) = uVar1;
          *(undefined4 *)(*(long *)(param_2 + 8) + 0x60) = 0x48572e00;
          lVar5 = param_1[0x18];
        }
        lVar6 = *(long *)(param_2 + 8);
        iVar2 = (**(code **)(*(long *)param_1[9] + 0x18))
                          ((long *)param_1[9],lVar6,lVar5,lVar4 * (ulong)(uVar3 - 1));
        if (uVar3 == 1) {
          lVar5 = *(long *)(lVar6 + 0x18);
          param_1[0x12] = *(long *)(lVar6 + 0x20);
          param_1[0x11] = lVar5;
        }
        if (*(uint *)(param_1 + 5) < uVar3) {
          *(uint *)(param_1 + 5) = uVar3;
        }
        *(int *)(param_1 + 0x1f) = (int)param_1[0x1f] + 1;
        if (param_1[0xe] != 0) {
          backupUpdate(param_1[0xe],uVar3,*(undefined8 *)(param_2 + 8));
        }
      }
    } while ((iVar2 == 0) && (param_2 = *(long *)(param_2 + 0x20), param_2 != 0));
  }
  return iVar2;
}

