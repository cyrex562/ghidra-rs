
/* WARNING: Unknown calling convention */

f32 cos_f32(f32 x)

{
  uint uVar1;
  f32 fVar2;
  double *pdVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_10;
  
                    /* Unresolved local var: f64 c1pio2@[???]
                       Unresolved local var: f64 c2pio2@[???]
                       Unresolved local var: f64 c3pio2@[???]
                       Unresolved local var: f64 c4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: i32 n@[???] */
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      return 1.0;
    }
    local_10 = (double)(float)x;
    goto switchD_00046fdc_caseD_0;
  }
  if ((uint)fVar2 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar2) {
      pdVar3 = (double *)&DAT_00047080;
      if ((uint)x < 0x80000000) {
        pdVar3 = (double *)&DAT_00047088;
      }
      local_10 = *pdVar3 + (double)(float)x;
switchD_00046fdc_caseD_2:
      local_10 = local_10 * local_10;
      return (f32)-(float)(local_10 * DAT_00047040 + 1.0 + local_10 * local_10 * DAT_00047058 +
                          local_10 * local_10 * local_10 * (DAT_00047050 + local_10 * DAT_00047048))
      ;
    }
    local_10 = DAT_00047078;
    if (-1 < (int)x) goto LAB_00046f58;
LAB_00046f84:
    local_10 = (double)(float)x + local_10;
  }
  else if ((uint)fVar2 < 0x40e231d6) {
    if (0x40afeddf < (uint)fVar2) {
      pdVar3 = (double *)&DAT_00047068;
      if ((uint)x < 0x80000000) {
        pdVar3 = (double *)&DAT_00047070;
      }
      local_10 = *pdVar3 + (double)(float)x;
switchD_00046fdc_caseD_0:
      local_10 = local_10 * local_10;
      return (f32)(float)(local_10 * DAT_00047040 + 1.0 + local_10 * local_10 * DAT_00047058 +
                         local_10 * local_10 * local_10 * (DAT_00047050 + local_10 * DAT_00047048));
    }
    local_10 = DAT_00047060;
    if (-1 < (int)x) goto LAB_00046f84;
LAB_00046f58:
    local_10 = local_10 - (double)(float)x;
  }
  else {
    if (0xfe < (uint)fVar2 >> 0x17) {
      return (f32)((float)x - (float)x);
    }
    uVar1 = rem_pio2f(x,(f64 *)&local_10);
    switch(uVar1 & 3) {
    case 0:
      goto switchD_00046fdc_caseD_0;
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
      dVar7 = local_10 * local_10;
      dVar5 = -(local_10 * dVar7);
      dVar6 = DAT_00047038 + dVar7 * DAT_00047030;
      local_10 = dVar5 * (DAT_00047028 + dVar7 * DAT_00047020) - local_10;
      dVar7 = dVar7 * dVar7;
      goto LAB_00046fb0;
    case 2:
      goto switchD_00046fdc_caseD_2;
    }
  }
  dVar4 = local_10 * local_10;
  dVar5 = local_10 * dVar4;
  dVar7 = dVar4 * dVar4;
  dVar6 = DAT_00047038 + dVar4 * DAT_00047030;
  local_10 = local_10 + dVar5 * (DAT_00047028 + dVar4 * DAT_00047020);
LAB_00046fb0:
  return (f32)(float)(local_10 + dVar5 * dVar7 * dVar6);
}

