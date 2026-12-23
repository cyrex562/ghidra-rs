
uint FUN_140019d30(longlong *param_1,byte *param_2,byte param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6)

{
  uint uVar1;
  undefined8 uVar2;
  
  uVar2 = FUN_140019d70(param_1,param_2,param_3,param_4,param_5,param_6);
  if (((uint)uVar2 == 0) && (*(char *)((longlong)param_1 + 99) == '\0')) {
    return 0;
  }
  uVar1 = FUN_1400303b0(param_1,(uint)uVar2);
  return uVar1;
}

