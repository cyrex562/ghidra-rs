
long log_value(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  long extraout_a2;
  long lVar2;
  long lVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  int *piVar7;
  long lVar8;
  undefined1 auVar9 [16];
  
  auVar9 = FUN_ram_01011fb0("%s=%d\n",param_1,param_2);
  auVar9._8_8_ = auVar9._8_8_;
  auVar9._0_8_ = auVar9._0_8_;
  lVar2 = -1;
  lVar4 = 1;
  uVar5 = 0;
  do {
    lVar3 = auVar9._0_8_ + -1;
    piVar7 = (int *)(auVar9._8_8_ + 4);
    auVar9._8_8_ = piVar7;
    auVar9._0_8_ = lVar3;
    if (uVar5 == (auVar9._0_8_ & ~((long)auVar9._0_8_ >> 0x1f))) {
      return lVar2;
    }
    if ((long)(int)(uVar5 + 1) < (long)auVar9._0_8_) {
      iVar1 = *(int *)(auVar9._8_8_ + uVar5 * 4);
      lVar6 = lVar4;
      do {
        lVar8 = (long)(*piVar7 + iVar1);
        if (1000 < lVar8) break;
        if ((iVar1 != *piVar7) && (lVar8 == extraout_a2)) {
          lVar2 = lVar6;
          break;
        }
        lVar6 = (long)((int)lVar6 + 1);
        lVar3 = (long)((int)lVar3 + -1);
        piVar7 = piVar7 + 1;
      } while (lVar3 != 0);
    }
    lVar4 = (long)((int)lVar4 + 0x11);
    uVar5 = uVar5 + 1;
    if (-1 < lVar2) {
      return lVar2;
    }
  } while( true );
}

