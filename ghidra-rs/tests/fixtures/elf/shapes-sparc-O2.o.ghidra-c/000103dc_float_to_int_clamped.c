
/* WARNING: Removing unreachable block (ram,0x000103dc) */
/* WARNING: Removing unreachable block (ram,0x0001044c) */
/* WARNING: Removing unreachable block (ram,0x00010438) */
/* WARNING: Removing unreachable block (ram,0x00010414) */

undefined8 float_to_int_clamped(undefined4 param_1,undefined4 param_2)

{
  double dVar1;
  double dVar2;
  byte bVar3;
  char cVar4;
  
  dVar1 = (double)CONCAT44(param_1,param_2);
  dVar2 = *float_to_int_clamped;
  bVar3 = (dVar1 < dVar2) + (dVar2 < dVar1) * '\x02' + (NAN(dVar1) || NAN(dVar2)) * '\x03';
  if (1 < bVar3 && bVar3 != 3) {
    return CONCAT44(param_2,1000);
  }
  dVar2 = *float_to_int_clamped;
  cVar4 = (dVar1 < dVar2) + (dVar2 < dVar1) * '\x02' + (NAN(dVar1) || NAN(dVar2)) * '\x03';
  if ((cVar4 == '\0' || cVar4 == '\x02') || cVar4 == '\x03') {
    return CONCAT44(param_2,(int)((ulonglong)(longlong)dVar1 >> 0x20));
  }
  return CONCAT44(param_2,0xfffffc18);
}

