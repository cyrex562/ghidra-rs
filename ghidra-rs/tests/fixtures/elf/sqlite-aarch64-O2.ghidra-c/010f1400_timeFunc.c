
void timeFunc(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  double dVar7;
  undefined1 auStack_b4 [100];
  long local_50;
  undefined8 uStack_48;
  undefined8 uStack_40;
  undefined8 uStack_38;
  double local_30;
  undefined8 uStack_28;
  
  iVar4 = isDate();
  if (iVar4 != 0) {
    return;
  }
  if (uStack_28._3_1_ != '\0') {
    iVar4 = uStack_40._4_4_;
    iVar6 = (int)uStack_38;
    goto LAB_010f1608;
  }
  if ((byte)uStack_28 == '\0') {
    if (uStack_28._2_1_ == '\0') {
      iVar6 = 1;
      iVar4 = 2000;
      iVar5 = 1;
LAB_010f147c:
      if (uStack_28._1_1_ == '\0') {
        iVar1 = iVar6 + 0xc;
        if (2 < iVar6) {
          iVar1 = iVar6;
        }
        iVar4 = iVar4 - (uint)(iVar6 < 3);
        uStack_28 = CONCAT71(uStack_28._1_7_,1);
        local_50 = (long)(((double)(int)(((iVar4 * -0x147b >> 0x13) - (iVar4 * -0x147b >> 0x1f)) +
                                         ((iVar4 * 0x147b >> 0x15) - (iVar4 * 0x147b >> 0x1f)) +
                                         (iVar1 * 0x4ab51 + 0x4ab51) / 10000 + iVar5 +
                                         (iVar4 * 0x8ead + 0xa445afcU) / 100 + 2) + -1524.5) *
                         86400000.0);
        goto LAB_010f1558;
      }
    }
    else if (0xffffc686 < (int)uStack_48 - 10000U) {
      iVar4 = (int)uStack_48;
      iVar6 = uStack_48._4_4_;
      iVar5 = (int)uStack_40;
      goto LAB_010f147c;
    }
    uStack_48 = 0;
    local_50 = 0;
    uStack_38 = 0;
    uStack_40 = 0;
    uStack_28 = 0x1000000000000;
  }
LAB_010f1558:
  uVar2 = uStack_28;
  uStack_28._0_2_ = (ushort)(byte)uStack_28;
  uVar3 = uStack_28;
  dVar7 = (double)((local_50 + 43200000) % 86400000) / 1000.0;
  iVar5 = (int)dVar7;
  iVar4 = iVar5 / 0xe10;
  iVar6 = (iVar5 % 0xe10) / 0x3c;
  uStack_40 = CONCAT44(iVar4,(int)uStack_40);
  uStack_38 = CONCAT44(uStack_38._4_4_,iVar6);
  uStack_28._4_4_ = SUB84(uVar2,4);
  uStack_28._0_4_ = CONCAT13(1,(int3)uVar3);
  local_30 = (dVar7 - (double)iVar5) + (double)((iVar5 % 0xe10) % 0x3c);
LAB_010f1608:
  sqlite3_snprintf(100,auStack_b4,"%02d:%02d:%02d",iVar4,iVar6,(int)local_30);
  setResultStrOrError(param_1,auStack_b4,0xffffffff,1,0xffffffffffffffff);
  return;
}

