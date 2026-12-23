
uint FUN_14002c690(longlong param_1)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  longlong lVar6;
  uint uVar7;
  longlong lVar8;
  uint uVar9;
  uint local_40;
  uint local_3c;
  
  lVar6 = *(longlong *)(param_1 + 8);
  lVar1 = *(longlong *)(param_1 + 0x28);
  lVar8 = *(longlong *)(lVar1 + 0x60);
  uVar9 = *(uint *)(lVar1 + 0x38);
  uVar2 = *(int *)(lVar1 + 0xc0) - 200;
  if (0 < (int)uVar2) {
    uVar4 = (ulonglong)uVar2 + 200;
    do {
      uVar9 = uVar9 + *(byte *)(lVar6 + -200 + uVar4);
      uVar4 = uVar4 - 200;
    } while (200 < uVar4);
  }
  *(byte *)(param_1 + 0x34) = *(byte *)(param_1 + 0x34) | 8;
  uVar2 = *(uint *)(param_1 + 0x30);
  local_3c = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
  uVar2 = (**(code **)(**(longlong **)(lVar1 + 0x50) + 0x18))
                    (*(longlong **)(lVar1 + 0x50),&local_3c,4,lVar8);
  if (uVar2 == 0) {
    lVar8 = lVar8 + 4;
    uVar2 = (**(code **)(**(longlong **)(lVar1 + 0x50) + 0x18))
                      (*(longlong **)(lVar1 + 0x50),lVar6,*(undefined4 *)(lVar1 + 0xc0),lVar8);
    if (uVar2 == 0) {
      local_40 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      uVar2 = (**(code **)(**(longlong **)(lVar1 + 0x50) + 0x18))
                        (*(longlong **)(lVar1 + 0x50),&local_40,4,
                         lVar8 + *(longlong *)(lVar1 + 0xc0));
      if (uVar2 == 0) {
        *(longlong *)(lVar1 + 0x60) = *(longlong *)(lVar1 + 0xc0) + *(longlong *)(lVar1 + 0x60) + 8;
        *(int *)(lVar1 + 0x34) = *(int *)(lVar1 + 0x34) + 1;
        uVar2 = FUN_140023c70(*(uint **)(lVar1 + 0x40),*(int *)(param_1 + 0x30));
        iVar5 = *(int *)(lVar1 + 0x80);
        if (0 < iVar5) {
          uVar9 = *(uint *)(param_1 + 0x30);
          uVar7 = 0;
          lVar6 = 0x18;
          lVar8 = 0;
          do {
            if (uVar9 <= *(uint *)(*(longlong *)(lVar1 + 0x78) + lVar6)) {
              uVar3 = FUN_140023c70(*(uint **)(*(longlong *)(lVar1 + 0x78) + -8 + lVar6),uVar9);
              uVar7 = uVar7 | uVar3;
              iVar5 = *(int *)(lVar1 + 0x80);
            }
            lVar8 = lVar8 + 1;
            lVar6 = lVar6 + 0x38;
          } while (lVar8 < iVar5);
          uVar2 = uVar7 | uVar2;
        }
      }
    }
  }
  return uVar2;
}

