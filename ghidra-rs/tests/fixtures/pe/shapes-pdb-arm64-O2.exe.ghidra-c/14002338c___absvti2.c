
ulong128 __absvti2(ulong128 param_1)

{
  code *pcVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar2 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar4 = (longlong)uVar2 >> 0x3f;
  uVar5 = (ulonglong)param_1 ^ uVar4;
  lVar3 = (uVar2 ^ uVar4) - (uVar4 + (uVar5 < uVar4));
  if (lVar3 < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1400233b8);
    (*pcVar1)();
  }
  return CONCAT88(lVar3,uVar5 - uVar4);
}

