
uchar * __memmove_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  code *pcVar1;
  uchar *puVar2;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140003204);
    (*pcVar1)();
  }
  puVar2 = memmoveFast(param_1,param_2,param_3);
  return puVar2;
}

