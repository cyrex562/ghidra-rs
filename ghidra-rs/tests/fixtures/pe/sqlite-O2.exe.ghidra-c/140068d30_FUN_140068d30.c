
void FUN_140068d30(longlong param_1,longlong param_2,char *param_3,char *param_4)

{
  if (param_2 != 0) {
    if (param_4 != (char *)0x0) {
      *(char **)(param_2 + 0x18) = param_4;
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | *(uint *)(param_4 + 4) & 0x200104;
    }
    if (param_3 != (char *)0x0) {
      *(char **)(param_2 + 0x10) = param_3;
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | *(uint *)(param_3 + 4) & 0x200104;
    }
    FUN_1400bf660(param_2);
    return;
  }
  if (param_3 != (char *)0x0) {
    FUN_14004fd70(param_1,param_3);
  }
  if (param_4 == (char *)0x0) {
    return;
  }
  FUN_14004fd70(param_1,param_4);
  return;
}

