
/* WARNING: Removing unreachable block (ram,0x001013c0) */
/* WARNING: Removing unreachable block (ram,0x0010142c) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong float_to_int_clamped(double param_1)

{
  int iVar1;
  double dVar2;
  byte bVar3;
  char cVar4;
  
  dVar2 = *float_to_int_clamped;
  bVar3 = (param_1 < dVar2) + (dVar2 < param_1) * '\x02' + (NAN(param_1) || NAN(dVar2)) * '\x03';
  if (bVar3 < 2 || bVar3 == 3) {
    dVar2 = *float_to_int_clamped;
    cVar4 = (param_1 < dVar2) + (dVar2 < param_1) * '\x02' + (NAN(param_1) || NAN(dVar2)) * '\x03';
    if ((cVar4 == '\0' || cVar4 == '\x02') || cVar4 == '\x03') {
      iVar1 = (int)((ulonglong)(longlong)param_1 >> 0x20);
    }
    else {
      iVar1 = -1000;
    }
  }
  else {
    iVar1 = 1000;
  }
  return (longlong)iVar1;
}

