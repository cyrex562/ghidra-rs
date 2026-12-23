
undefined8 FUN_14002c930(longlong param_1,char *param_2)

{
  longlong lVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  uint uVar10;
  longlong lVar11;
  uint local_40;
  undefined4 uStack_3c;
  
  uVar5 = 0;
  if ((param_2 != (char *)0x0) && (*(char *)(param_1 + 9) != '\x04')) {
    lVar1 = **(longlong **)(param_1 + 0x50);
    if (lVar1 != 0) {
      *(undefined1 *)(param_1 + 0x18) = 1;
      cVar2 = *param_2;
      if (cVar2 == '\0') {
        uVar6 = 0;
        uVar10 = 0;
        lVar11 = 0;
      }
      else {
        lVar11 = 0;
        uVar10 = 0;
        do {
          uVar10 = uVar10 + (int)cVar2;
          cVar2 = param_2[lVar11 + 1];
          lVar11 = lVar11 + 1;
        } while (cVar2 != '\0');
        uVar6 = (uint)lVar11;
      }
      lVar8 = *(longlong *)(param_1 + 0x60);
      if (*(char *)(param_1 + 0xc) != '\0') {
        if (lVar8 == 0) {
          lVar8 = 0;
        }
        else {
          uVar7 = lVar8 - 1;
          uVar9 = (ulonglong)*(uint *)(param_1 + 0xb8);
          if (uVar7 >> 0x20 == 0) {
            uVar7 = (uVar7 & 0xffffffff) / uVar9;
          }
          else {
            uVar7 = (longlong)uVar7 / (longlong)uVar9;
          }
          lVar8 = (uVar7 + 1) * uVar9;
        }
        *(longlong *)(param_1 + 0x60) = lVar8;
      }
      uVar7 = *(ulonglong *)(param_1 + 0xc0);
      if (((longlong)(int)DAT_14011ca20 | uVar7) >> 0x20 == 0) {
        iVar3 = (int)((ulonglong)DAT_14011ca20 / (uVar7 & 0xffffffff));
      }
      else {
        iVar3 = (int)((longlong)(int)DAT_14011ca20 / (longlong)uVar7);
      }
      uVar4 = iVar3 + 1;
      local_40 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 * 0x1000000
      ;
      uVar5 = (**(code **)(lVar1 + 0x18))(*(longlong **)(param_1 + 0x50),&local_40,4,lVar8);
      if ((int)uVar5 == 0) {
        uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                          (*(longlong **)(param_1 + 0x50),param_2,uVar6,lVar8 + 4);
        if ((int)uVar5 == 0) {
          lVar11 = lVar8 + 4 + lVar11;
          local_40 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18
          ;
          uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                            (*(longlong **)(param_1 + 0x50),&local_40,4,lVar11);
          if ((int)uVar5 == 0) {
            local_40 = uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 |
                       uVar10 << 0x18;
            uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                              (*(longlong **)(param_1 + 0x50),&local_40,4,lVar11 + 4);
            if ((int)uVar5 == 0) {
              uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                                (*(longlong **)(param_1 + 0x50),&DAT_1400fe7bb,8,lVar11 + 8);
              if ((int)uVar5 == 0) {
                *(ulonglong *)(param_1 + 0x60) =
                     (ulonglong)uVar6 + *(longlong *)(param_1 + 0x60) + 0x14;
                uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x30))
                                  (*(longlong **)(param_1 + 0x50),&local_40);
                if ((int)uVar5 == 0) {
                  uVar5 = 0;
                  if (*(longlong *)(param_1 + 0x60) < CONCAT44(uStack_3c,local_40)) {
                    uVar5 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x20))();
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  return uVar5;
}

