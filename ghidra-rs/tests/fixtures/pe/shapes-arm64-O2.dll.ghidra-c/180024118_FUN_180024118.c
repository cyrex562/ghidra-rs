
int FUN_180024118(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  
  uVar1 = (uint)(!CARRY8(param_4,~param_2) &&
                !CARRY8(param_4 + ~param_2,(ulonglong)(param_1 <= param_3)));
  if (!CARRY8(param_2,~param_4) && !CARRY8(param_2 + ~param_4,(ulonglong)(param_3 <= param_1))) {
    uVar1 = 0xffffffff;
  }
  return uVar1 + 1;
}

