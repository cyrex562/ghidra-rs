
void FUN_140052300(undefined8 *param_1)

{
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uVar1;
  
  UNRECOVERED_JUMPTABLE = (code *)*param_1;
  uVar1 = param_1[1];
  FUN_140007720(param_1);
                    /* WARNING: Could not recover jumptable at 0x000140052325. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(uVar1);
  return;
}

