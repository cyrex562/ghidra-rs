
int __mulvsi3(int param_1,int param_2)

{
  code *pcVar1;
  int iVar2;
  
  iVar2 = (int)((longlong)param_2 * (longlong)param_1);
  if ((longlong)param_2 * (longlong)param_1 != (longlong)iVar2) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x14002326c);
    (*pcVar1)();
  }
  return iVar2;
}

