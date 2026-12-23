
longdouble vsum_doubles(uint param_1,double *param_2)

{
  uint uVar1;
  double dVar2;
  
  if ((int)param_1 < 1) {
    dVar2 = 0.0;
  }
  else {
    uVar1 = param_1 & 7;
    dVar2 = 0.0;
    if (7 < param_1) {
      param_1 = param_1 & 0x7ffffff8;
      do {
        dVar2 = dVar2 + *param_2 + param_2[1] + param_2[2] + param_2[3] + param_2[4] + param_2[5] +
                param_2[6] + param_2[7];
        param_2 = param_2 + 8;
        param_1 = param_1 - 8;
      } while (param_1 != 0);
      if (uVar1 == 0) goto LAB_00012b40;
    }
    do {
      dVar2 = dVar2 + *param_2;
      param_2 = param_2 + 1;
      uVar1 = uVar1 - 1;
    } while (uVar1 != 0);
  }
LAB_00012b40:
  return (longdouble)dVar2;
}

