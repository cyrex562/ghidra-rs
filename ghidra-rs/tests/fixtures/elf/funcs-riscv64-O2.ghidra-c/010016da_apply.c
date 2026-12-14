
void apply(code *UNRECOVERED_JUMPTABLE,undefined8 param_2)

{
  gp = &__global_pointer_;
                    /* WARNING: Could not recover jumptable at 0x010016ec. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(param_2);
  return;
}

