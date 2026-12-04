
undefined8 FUN_140052120(PCONDITION_VARIABLE param_1,PSRWLOCK param_2)

{
  SleepConditionVariableSRW(param_1,param_2,0xffffffff,0);
  return 0;
}

