
ulong128 __negvti2(ulong128 param_1)

{
  code *pcVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar3 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  lVar2 = (longlong)param_1;
  if (lVar2 == 0 && lVar3 == -0x8000000000000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140023368);
    (*pcVar1)();
  }
  return CONCAT88(-(lVar3 + (ulonglong)(lVar2 != 0)),-lVar2);
}

