
void FUN_00401f40(int *param_1)

{
  undefined4 uVar1;
  char *pcVar2;
  code *UNRECOVERED_JUMPTABLE;
  
  if (*param_1 - 1U < 6) {
    pcVar2 = (&PTR_s_Argument_domain_error__DOMAIN__0042d230)[*param_1 - 1U];
  }
  else {
    pcVar2 = "Unknown error";
  }
  uVar1 = __acrt_iob_func(2);
  FUN_0042bb50(uVar1,"_matherr(): %s in %s(%g, %g)  (retval=%g)\n",pcVar2,param_1[1]);
                    /* WARNING: Could not recover jumptable at 0x00401f90. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(0);
  return;
}

