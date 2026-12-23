
undefined4 newton_sqrt(void)

{
  double in_d0;
  double dVar1;
  
  dVar1 = 1.0;
  if (1.0 < in_d0) {
    dVar1 = in_d0 * 0.5;
  }
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  dVar1 = (dVar1 + in_d0 / dVar1) * 0.5;
  return SUB84((dVar1 + in_d0 / dVar1) * 0.5,0);
}

