
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __aeabi_read_tp(void)

{
  coproc_movefrom_User_R_Thread_and_Process_ID();
  return;
}

