
longdouble newton_sqrt(double param_1)

{
  double dVar1;
  
  dVar1 = (double)(~-(ulonglong)(1.0 < param_1) & 0x3ff0000000000000 |
                  (ulonglong)(param_1 * 0.5) & -(ulonglong)(1.0 < param_1));
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  dVar1 = (param_1 / dVar1 + dVar1) * 0.5;
  return (longdouble)((param_1 / dVar1 + dVar1) * 0.5);
}

