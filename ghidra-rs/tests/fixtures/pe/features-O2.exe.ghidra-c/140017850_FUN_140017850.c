
double FUN_140017850(double param_1)

{
  double dVar1;
  uint uVar2;
  
  if (NAN(param_1)) {
    return NAN;
  }
  uVar2 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  if (uVar2 < 0x408ff000) {
    if (0x3c8fffff < uVar2) {
LAB_140017926:
      uVar2 = SUB84(param_1 + 26388279066624.0,0) + 0x80;
      dVar1 = FUN_14000aeb0((ulonglong)((uVar2 & 0xff) << 4),(ulonglong)(uint)((int)uVar2 >> 8));
      return dVar1;
    }
    dVar1 = param_1 + 1.0;
  }
  else if ((longlong)param_1 < 0 || uVar2 < 0x40900000) {
    if (0x7fefffff < uVar2) {
      return -1.0 / param_1;
    }
    if ((-1 < (longlong)param_1) || (dVar1 = 0.0, -1075.0 < param_1)) goto LAB_140017926;
  }
  else {
    dVar1 = param_1 * 8.98846567431158e+307;
  }
  return dVar1;
}

