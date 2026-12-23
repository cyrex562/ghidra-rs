
int FUN_140024394(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  
  uVar1 = (uint)((longlong)(param_4 - (param_2 + (param_1 > param_3))) < 0 !=
                (SCARRY8(param_4,~param_2) !=
                SCARRY8(param_4 + ~param_2,(ulonglong)(param_1 <= param_3))));
  if ((longlong)(param_2 - (param_4 + (param_3 > param_1))) < 0 !=
      (SCARRY8(param_2,~param_4) != SCARRY8(param_2 + ~param_4,(ulonglong)(param_3 <= param_1)))) {
    uVar1 = 0xffffffff;
  }
  return uVar1 + 1;
}

