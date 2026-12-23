
void FUN_1400c0260(longlong *param_1,longlong param_2,undefined8 param_3,int param_4)

{
  if (param_2 != 0) {
    do {
      if ((*(longlong *)(param_2 + 0x18) != 0) &&
         ((param_4 != 0 || ((*(uint *)(param_2 + 4) & 0x40000) == 0)))) {
        FUN_1400c0030(param_1,1,0x140106869,*(undefined8 *)(param_2 + 0x38));
      }
      param_2 = *(longlong *)(param_2 + 0x10);
    } while (param_2 != 0);
  }
  return;
}

