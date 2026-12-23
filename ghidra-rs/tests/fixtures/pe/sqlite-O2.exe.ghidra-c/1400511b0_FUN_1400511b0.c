
void FUN_1400511b0(longlong param_1,undefined1 (*param_2) [16],double param_3,undefined8 param_4)

{
  uint uVar1;
  double local_res18;
  undefined8 local_res20;
  
  if (*(int *)(param_1 + 0x1c) != 0) {
    *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) + -1;
    *(int *)(param_1 + 0x20) = *(int *)(param_1 + 0x20) + 1;
    uVar1 = *(uint *)(param_1 + 0x50);
    local_res18 = param_3;
    local_res20 = param_4;
    if ((ulonglong)uVar1 != 0) {
      if (uVar1 + 1 < *(uint *)(param_1 + 0x48)) {
        *(uint *)(param_1 + 0x50) = uVar1 + 1;
        *(undefined1 *)(*(longlong *)(param_1 + 0x40) + (ulonglong)uVar1) = 10;
      }
      else {
        FUN_140005af0((longlong *)(param_1 + 0x38),(undefined8 *)&DAT_1400ff9ed,1);
      }
    }
    if (*(longlong *)(param_1 + 0x28) != 0) {
      FUN_1400058e0();
    }
    FUN_140002f60((longlong *)(param_1 + 0x38),param_2,&local_res18);
    if (*(char *)(param_1 + 0x54) == '\a') {
      *(undefined4 *)(param_1 + 0x24) = 1;
    }
  }
  return;
}

