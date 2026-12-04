
void FUN_140007050(undefined8 *param_1,undefined8 param_2,longlong *param_3,undefined4 param_4)

{
  uint uVar1;
  longlong lVar2;
  
  uVar1 = *(uint *)(param_1 + 1);
  lVar2 = (longlong)((int)uVar1 >> 8);
  if ((uVar1 & 1) != 0) {
    lVar2 = *(longlong *)(*param_3 + lVar2);
  }
  if ((uVar1 & 2) == 0) {
    param_4 = 2;
  }
                    /* WARNING: Could not recover jumptable at 0x000140007085. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(longlong *)*param_1 + 0x30))
            ((longlong *)*param_1,param_2,(longlong)param_3 + lVar2,param_4);
  return;
}

