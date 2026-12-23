
undefined8 FUN_1400281b0(longlong param_1,int param_2,longlong param_3,uint *param_4,uint *param_5)

{
  ulonglong uVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  longlong local_30;
  uint local_28;
  uint local_24;
  
  if (*(longlong *)(param_1 + 0x60) == 0) {
    uVar3 = (ulonglong)*(uint *)(param_1 + 0xb8);
    lVar5 = 0;
  }
  else {
    uVar1 = *(longlong *)(param_1 + 0x60) - 1;
    uVar3 = (ulonglong)*(uint *)(param_1 + 0xb8);
    if (uVar1 >> 0x20 == 0) {
      uVar1 = (uVar1 & 0xffffffff) / uVar3;
    }
    else {
      uVar1 = (longlong)uVar1 / (longlong)uVar3;
    }
    lVar5 = (uVar1 + 1) * uVar3;
  }
  *(longlong *)(param_1 + 0x60) = lVar5;
  uVar2 = 0x65;
  if ((longlong)(uVar3 + lVar5) <= param_3) {
    if ((param_2 != 0) || (lVar5 != *(longlong *)(param_1 + 0x68))) {
      uVar2 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x10))
                        (*(longlong **)(param_1 + 0x50),&local_30,8,lVar5);
      if ((int)uVar2 != 0) {
        return uVar2;
      }
      if (local_30 != -0x289c5edf06fa2a27) {
        return 0x65;
      }
    }
    uVar2 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x10))
                      (*(longlong **)(param_1 + 0x50),&local_24,4,lVar5 + 8);
    if ((int)uVar2 == 0) {
      *param_4 = local_24 >> 0x18 | (local_24 & 0xff0000) >> 8 | (local_24 & 0xff00) << 8 |
                 local_24 << 0x18;
      uVar2 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x10))
                        (*(longlong **)(param_1 + 0x50),&local_24,4,lVar5 + 0xc);
      if ((int)uVar2 == 0) {
        *(uint *)(param_1 + 0x38) =
             local_24 >> 0x18 | (local_24 & 0xff0000) >> 8 | (local_24 & 0xff00) << 8 |
             local_24 << 0x18;
        uVar2 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x10))
                          (*(longlong **)(param_1 + 0x50),&local_24,4,lVar5 + 0x10);
        if ((int)uVar2 == 0) {
          *param_5 = local_24 >> 0x18 | (local_24 & 0xff0000) >> 8 | (local_24 & 0xff00) << 8 |
                     local_24 << 0x18;
          lVar4 = *(longlong *)(param_1 + 0x60);
          if (lVar4 == 0) {
            uVar2 = FUN_1400287e0(*(longlong **)(param_1 + 0x50),lVar5 + 0x14,&local_28);
            if ((int)uVar2 != 0) {
              return uVar2;
            }
            uVar2 = FUN_1400287e0(*(longlong **)(param_1 + 0x50),lVar5 + 0x18,&local_24);
            if ((int)uVar2 != 0) {
              return uVar2;
            }
            if (local_24 == 0) {
              local_24 = *(uint *)(param_1 + 0xc0);
            }
            if (local_28 - 0x10001 < 0xffff001f || local_24 - 0x10001 < 0xffff01ff) {
              return 0x65;
            }
            if ((local_24 + 0x1ffff & local_24) != 0) {
              return 0x65;
            }
            if ((local_28 + 0x1ffff & local_28) != 0) {
              return 0x65;
            }
            uVar2 = FUN_140021d10(param_1,&local_24,0xffffffff);
            *(uint *)(param_1 + 0xb8) = local_28;
            lVar4 = *(longlong *)(param_1 + 0x60);
          }
          else {
            local_28 = *(uint *)(param_1 + 0xb8);
            uVar2 = 0;
          }
          *(ulonglong *)(param_1 + 0x60) = (ulonglong)local_28 + lVar4;
        }
      }
    }
  }
  return uVar2;
}

