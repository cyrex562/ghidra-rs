
byte FUN_14000ef60(longlong *param_1)

{
  byte bVar1;
  PEXCEPTION_ROUTINE puVar2;
  code *pcVar3;
  
  bVar1 = 0;
  if ((char)param_1[0xcb] == '\0') {
    puVar2 = RtlVirtualUnwind(2,param_1[0xc],param_1[0xb],(PRUNTIME_FUNCTION)param_1[0xd],
                              (PCONTEXT)param_1[0x10],(PVOID *)(param_1 + 0x12),
                              (PDWORD64)(param_1 + 0xe),(PKNONVOLATILE_CONTEXT_POINTERS)0x0);
    param_1[0x11] = (longlong)puVar2;
    param_1[4] = param_1[0x12];
    pcVar3 = FUN_14000e920;
    if (puVar2 == (PEXCEPTION_ROUTINE)0x0) {
      pcVar3 = (code *)0x0;
    }
    param_1[5] = (longlong)pcVar3;
    (**(code **)(*param_1 + 0x68))(param_1,1);
    bVar1 = *(byte *)(param_1 + 0xcb) ^ 1;
  }
  return bVar1;
}

