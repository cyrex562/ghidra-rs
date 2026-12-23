
ulonglong FUN_140025900(longlong param_1,int param_2,undefined8 *param_3)

{
  int iVar1;
  longlong lVar2;
  undefined1 (*pauVar3) [16];
  ulonglong uVar4;
  undefined8 uVar5;
  
  if (*(int *)(param_1 + 0x28) <= param_2) {
    iVar1 = (int)((longlong)param_2 + 1);
    lVar2 = FUN_140002de0(*(longlong *)(param_1 + 0x30),(longlong)iVar1 << 3);
    if (lVar2 == 0) {
      uVar4 = 7;
      uVar5 = 0;
      goto LAB_1400259f1;
    }
    FUN_1400d1de0((undefined1 (*) [16])(lVar2 + (longlong)*(int *)(param_1 + 0x28) * 8),0,
                  (((longlong)param_2 + 1) - (longlong)*(int *)(param_1 + 0x28)) * 8);
    *(longlong *)(param_1 + 0x30) = lVar2;
    *(int *)(param_1 + 0x28) = iVar1;
  }
  if (*(char *)(param_1 + 0x3f) == '\x02') {
    pauVar3 = (undefined1 (*) [16])FUN_140002c10(0x8000);
    if (pauVar3 == (undefined1 (*) [16])0x0) {
      uVar4 = 7;
    }
    else {
      FUN_1400d1de0(pauVar3,0,0x8000);
      uVar4 = 0;
    }
    *(undefined1 (**) [16])(*(longlong *)(param_1 + 0x30) + (longlong)param_2 * 8) = pauVar3;
  }
  else {
    uVar4 = (**(code **)(**(longlong **)(param_1 + 8) + 0x68))
                      (*(longlong **)(param_1 + 8),param_2,0x8000,*(undefined1 *)(param_1 + 0x40),
                       (longlong)param_2 * 8 + *(longlong *)(param_1 + 0x30));
    iVar1 = (int)uVar4;
    if (iVar1 == 0) {
      uVar4 = 0;
      if ((0 < param_2) && (DAT_14011cbb8 != (code *)0x0)) {
        iVar1 = (*DAT_14011cbb8)(600);
        uVar4 = 0;
        if (iVar1 != 0) {
          uVar4 = 7;
        }
      }
    }
    else if ((char)uVar4 == '\b') {
      *(byte *)(param_1 + 0x42) = *(byte *)(param_1 + 0x42) | 2;
      uVar4 = uVar4 & 0xffffffff;
      if (iVar1 == 8) {
        uVar4 = 0;
      }
    }
  }
  uVar5 = *(undefined8 *)(*(longlong *)(param_1 + 0x30) + (longlong)param_2 * 8);
LAB_1400259f1:
  *param_3 = uVar5;
  return uVar4;
}

