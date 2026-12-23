
/* WARNING: Removing unreachable block (ram,0x000106ec) */

undefined8 dispatch(uint param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  
  uVar1 = 0;
  if (param_1 < 3) {
    uVar1 = param_2;
    (**(code **)(&DAT_40000002 + param_1 * 4))(param_2,param_3);
  }
  return CONCAT44(param_2,uVar1);
}

