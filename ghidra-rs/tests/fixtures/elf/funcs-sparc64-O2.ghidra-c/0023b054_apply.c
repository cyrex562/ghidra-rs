
/* WARNING: Removing unreachable block (ram,0x0023b054) */
/* WARNING: Removing unreachable block (ram,0x0023b05c) */

void apply(code *UNRECOVERED_JUMPTABLE,undefined8 param_2,undefined8 param_3,undefined8 param_4,
          undefined8 param_5,undefined8 param_6)

{
                    /* WARNING: Could not recover jumptable at 0x0023b05c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(param_2,param_2,UNRECOVERED_JUMPTABLE,param_4,param_5,param_6);
  return;
}

