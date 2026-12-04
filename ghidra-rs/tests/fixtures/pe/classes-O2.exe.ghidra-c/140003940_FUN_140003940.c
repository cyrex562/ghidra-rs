
void FUN_140003940(longlong *param_1,longlong param_2,longlong *param_3,undefined4 param_4)

{
  uint uVar1;
  longlong lVar2;
  
  uVar1 = *(uint *)(param_1 + 1);
  if (*(char *)(param_2 + 0x4f) == '\x01') {
    lVar2 = (longlong)((int)uVar1 >> 8);
    if ((uVar1 & 1) != 0) {
      lVar2 = *(longlong *)(*param_3 + lVar2);
    }
  }
  else if ((uVar1 & 1) == 0) {
    lVar2 = (longlong)((int)uVar1 >> 8);
  }
  else {
    *(undefined8 *)(param_2 + 0x50) = *(undefined8 *)(*param_1 + 8);
    lVar2 = 0;
    param_3 = (longlong *)0x0;
  }
  if ((uVar1 & 2) == 0) {
    param_4 = 2;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400039a4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(longlong *)*param_1 + 0x38))
            ((longlong *)*param_1,param_2,lVar2 + (longlong)param_3,param_4);
  return;
}

