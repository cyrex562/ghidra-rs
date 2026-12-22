
/* WARNING: Removing unreachable block (ram,0x004817c0) */
/* WARNING: Removing unreachable block (ram,0x0048182c) */

longlong float_to_int_clamped(double param_1)

{
  int iVar1;
  byte bVar2;
  char cVar3;
  
  bVar2 = (param_1 < 1000.0) + (1000.0 < param_1) * '\x02' + NAN(param_1) * '\x03';
  if (bVar2 < 2 || bVar2 == 3) {
    cVar3 = (param_1 < -1000.0) + (-1000.0 < param_1) * '\x02' + NAN(param_1) * '\x03';
    if ((cVar3 == '\0' || cVar3 == '\x02') || cVar3 == '\x03') {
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

