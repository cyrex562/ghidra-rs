
/* WARNING: Removing unreachable block (ram,0x0025dcfc) */
/* WARNING: Removing unreachable block (ram,0x0025dd88) */

void FUN_0025dcfc(double param_1,double param_2,double param_3,undefined8 param_4,ulonglong param_5,
                 ulonglong param_6,ulonglong param_7,longlong param_8)

{
  ulonglong uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  bool bVar5;
  
  dVar2 = param_1 + param_2;
  dVar3 = (param_2 - (dVar2 - param_1)) + (param_1 - (dVar2 - (dVar2 - param_1)));
  dVar4 = (double)fzerod();
  uVar1 = param_5;
  if ((char)((dVar3 < dVar4) + (dVar4 < dVar3) * '\x02' + (NAN(dVar3) || NAN(dVar4)) * '\x03') !=
      '\0') {
    param_8 = -param_5;
    bVar5 = ((uint)((ulonglong)dVar2 >> 0x34) & 0x7ff) + (int)param_5 != 0;
    uVar1 = (ulonglong)bVar5;
    param_7 = (ulonglong)dVar2 & 1;
    param_6 = (ulonglong)(param_7 == 0);
    param_3 = dVar2;
    if ((param_7 == 0) != bVar5) {
      uVar1 = ((ulonglong)dVar3 ^ (ulonglong)dVar2) >> 0x3e & 2;
      param_3 = (double)(((longlong)dVar2 - uVar1) + 1);
      dVar2 = param_3;
    }
  }
  FUN_00243738(dVar2,param_3,param_5,uVar1,param_6,param_7,param_8);
  return;
}

