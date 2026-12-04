
void FUN_140006bf0(undefined8 param_1,longlong param_2,longlong param_3,longlong param_4,int param_5
                  )

{
  int iVar1;
  
  *(undefined1 *)(param_2 + 0x4d) = 1;
  if (param_4 != *(longlong *)(param_2 + 8)) {
    return;
  }
  *(undefined1 *)(param_2 + 0x4c) = 1;
  if (*(longlong *)(param_2 + 0x20) == 0) {
    *(longlong *)(param_2 + 0x20) = param_3;
    *(int *)(param_2 + 0x30) = param_5;
    *(undefined4 *)(param_2 + 0x3c) = 1;
    if (param_5 != 1) {
      return;
    }
    if (*(int *)(param_2 + 0x48) != 1) {
      return;
    }
  }
  else if (*(longlong *)(param_2 + 0x20) == param_3) {
    iVar1 = *(int *)(param_2 + 0x30);
    if (*(int *)(param_2 + 0x30) == 2) {
      *(int *)(param_2 + 0x30) = param_5;
      iVar1 = param_5;
    }
    if (iVar1 != 1 || *(int *)(param_2 + 0x48) != 1) {
      return;
    }
  }
  else {
    *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
  }
  *(undefined1 *)(param_2 + 0x4e) = 1;
  return;
}

