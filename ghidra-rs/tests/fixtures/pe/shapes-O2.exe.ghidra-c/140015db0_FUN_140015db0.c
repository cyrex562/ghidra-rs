
void FUN_140015db0(ulonglong param_1,double param_2,uint param_3)

{
  undefined1 auVar1 [16];
  uint uVar2;
  int iVar3;
  uint uVar4;
  double in_XMM0_Qa;
  double dVar5;
  double dVar6;
  undefined8 in_XMM1_Qb;
  
  dVar5 = in_XMM0_Qa + param_2;
  dVar6 = (param_2 - (dVar5 - in_XMM0_Qa)) + (in_XMM0_Qa - (dVar5 - (dVar5 - in_XMM0_Qa)));
  if ((dVar6 != 0.0) || (NAN(dVar6))) {
    uVar2 = (uint)((ulonglong)dVar5 >> 0x20);
    iVar3 = (uVar2 >> 0x14 & 0x7ff) + param_3;
    uVar4 = CONCAT31((int3)((uint)iVar3 >> 8),iVar3 != 0);
    param_1 = (ulonglong)uVar4;
    if ((((ulonglong)dVar5 & 1) == 0) != (iVar3 != 0)) {
      auVar1._8_8_ = in_XMM1_Qb;
      auVar1._0_8_ = dVar6;
      uVar4 = movmskpd(uVar4,auVar1);
      param_1 = -(ulonglong)
                 (((uint)(((ulonglong)uVar4 << 0x3f) >> 0x20) ^ uVar2) >> 0x1e & 0xfffffffe);
    }
  }
  FUN_14000a660(param_1,(ulonglong)param_3);
  return;
}

