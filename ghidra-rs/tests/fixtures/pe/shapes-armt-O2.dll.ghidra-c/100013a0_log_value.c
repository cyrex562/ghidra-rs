
void log_value(undefined4 param_1)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  code *UNRECOVERED_JUMPTABLE;
  undefined4 uStack_c;
  
                    /* 0x13a1  22  log_value */
  uStack_c = param_1;
  puVar1 = (undefined4 *)FUN_1002bcfc();
  uVar3 = *puVar1;
  uVar4 = puVar1[1];
  uVar2 = __acrt_iob_func(1);
  __stdio_common_vfprintf(uVar3,uVar4,uVar2,"%s=%d\n",0,&uStack_c);
                    /* WARNING: Could not recover jumptable at 0x10002184. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}

