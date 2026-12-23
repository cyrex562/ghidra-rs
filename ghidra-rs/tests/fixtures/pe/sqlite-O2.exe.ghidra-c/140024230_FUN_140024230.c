
void FUN_140024230(longlong param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  longlong local_28;
  
  if (DAT_14011ea70 != (code *)0x0) {
    (*DAT_14011ea70)();
  }
  iVar1 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x30))
                    (*(longlong **)(param_1 + 0x10),&local_28);
  if ((iVar1 == 0) && (iVar1 = 0, param_2 < local_28)) {
    iVar1 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x20))
                      (*(longlong **)(param_1 + 0x10),param_2);
  }
  if (DAT_14011ea78 != (code *)0x0) {
    (*DAT_14011ea78)();
  }
  if (iVar1 != 0) {
    FUN_140005f90(iVar1,(undefined1 (*) [16])"cannot limit WAL size: %s",*(double *)(param_1 + 0x80)
                  ,param_4);
  }
  return;
}

