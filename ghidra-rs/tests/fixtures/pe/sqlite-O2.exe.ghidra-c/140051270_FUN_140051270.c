
void FUN_140051270(undefined8 *param_1,uint param_2,byte param_3,uint param_4)

{
  int iVar1;
  undefined8 uVar2;
  uint *puVar3;
  uint local_30;
  byte local_29;
  
  puVar3 = &local_30;
  uVar2 = FUN_14002d8b0((longlong *)*param_1,param_2,(char *)&local_29,puVar3);
  iVar1 = (int)uVar2;
  if (iVar1 == 0) {
    if (local_29 != param_3 || local_30 != param_4) {
      FUN_1400511b0((longlong)param_1,
                    (undefined1 (*) [16])"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                    (double)(ulonglong)param_2,(ulonglong)param_3);
    }
  }
  else {
    if ((iVar1 == 0xc0a) || (iVar1 == 7)) {
      *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    }
    FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Failed to read ptrmap key=%d",
                  (double)(ulonglong)param_2,puVar3);
  }
  return;
}

