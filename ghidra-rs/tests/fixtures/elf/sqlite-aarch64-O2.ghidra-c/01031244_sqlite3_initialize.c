
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 sqlite3_initialize(void)

{
  byte bVar1;
  long lVar2;
  int iVar3;
  usize uVar4;
  undefined8 uVar5;
  uint uVar6;
  long *plVar7;
  long lVar8;
  long lVar9;
  byte *pbVar10;
  long *plVar11;
  byte *pbVar12;
  c_char *pcVar13;
  long lVar14;
  
  if (DAT_0111869c != 0) {
    return 0;
  }
  DAT_011186a4 = 1;
  if (DAT_011186a8 == 0) {
    if (DAT_01118568 == 0) {
      sqlite3_config(4,&sqlite3MemSetDefault_defaultMethods);
    }
    mem0 = 8;
    if (((DAT_01118680 == (long *)0x0) || ((int)DAT_01118688 < 0x200)) || (DAT_0111868c < 1)) {
      DAT_01118680 = (long *)0x0;
      DAT_01118688 = 0;
    }
    uVar5 = (*DAT_01118590)(DAT_011185a0);
    if ((int)uVar5 != 0) {
      mem0 = 0;
      DAT_0111a780 = 0;
      DAT_0111a788 = 0;
      _DAT_0111a790 = 0;
      return uVar5;
    }
  }
  DAT_011186a8 = 1;
  if (DAT_011186b8 == 0) {
    DAT_011186b8 = 8;
  }
  DAT_011186b0 = DAT_011186b0 + 1;
  if (DAT_0111869c != 0 || DAT_011186a0 != 0) {
    uVar5 = 0;
    goto LAB_010317b0;
  }
  lVar14 = 0;
  DAT_011186a0 = 1;
  uRam000000000111a6c0 = 0;
  sqlite3BuiltinFunctions = 0;
  uRam000000000111a6d0 = 0;
  _DAT_0111a6c8 = 0;
  uRam000000000111a6e0 = 0;
  _DAT_0111a6d8 = 0;
  uRam000000000111a6f0 = 0;
  _DAT_0111a6e8 = 0;
  uRam000000000111a700 = 0;
  _DAT_0111a6f8 = 0;
  uRam000000000111a710 = 0;
  _DAT_0111a708 = 0;
  uRam000000000111a720 = 0;
  _DAT_0111a718 = 0;
  uRam000000000111a730 = 0;
  _DAT_0111a728 = 0;
  uRam000000000111a740 = 0;
  _DAT_0111a738 = 0;
  uRam000000000111a750 = 0;
  _DAT_0111a748 = 0;
  uRam000000000111a760 = 0;
  _DAT_0111a758 = 0;
  DAT_0111a768 = 0;
  do {
    lVar2 = lVar14 * 0x48;
    pcVar13 = (&PTR_s_sqlite_rename_column_01119ca8)[lVar14 * 9];
    if (pcVar13 == (c_char *)0x0) {
      uVar6 = 0;
    }
    else {
      uVar4 = strlen(pcVar13);
      uVar6 = (uint)uVar4 & 0x3fffffff;
    }
    uVar6 = (uVar6 + *pcVar13) % 0x17;
    lVar8 = (&sqlite3BuiltinFunctions)[uVar6];
    if (lVar8 != 0) {
      lVar9 = lVar8;
LAB_01031398:
      pbVar10 = *(byte **)(lVar9 + 0x38);
      pbVar12 = pcVar13;
      do {
        bVar1 = *pbVar10;
        if (bVar1 == *pbVar12) {
          if (bVar1 == 0) {
            *(undefined8 *)(&DAT_01119c80 + lVar2) = *(undefined8 *)(lVar9 + 0x10);
            *(undefined **)(lVar9 + 0x10) = &sqlite3AlterFunctions_aAlterTableFuncs + lVar2;
            goto LAB_0103134c;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) goto LAB_010313d4;
        pbVar10 = pbVar10 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
LAB_010313dc:
    *(undefined8 *)(&DAT_01119c80 + lVar2) = 0;
    *(long *)(&DAT_01119cb0 + lVar2) = lVar8;
    (&sqlite3BuiltinFunctions)[uVar6] = &sqlite3AlterFunctions_aAlterTableFuncs + lVar2;
LAB_0103134c:
    lVar14 = lVar14 + 1;
  } while (lVar14 != 5);
  lVar14 = 0;
  do {
    lVar2 = lVar14 * 0x48;
    pcVar13 = (&PTR_row_numberName_01119e10)[lVar14 * 9];
    if (pcVar13 == (c_char *)0x0) {
      uVar6 = 0;
    }
    else {
      uVar4 = strlen(pcVar13);
      uVar6 = (uint)uVar4 & 0x3fffffff;
    }
    uVar6 = (uVar6 + *pcVar13) % 0x17;
    lVar8 = (&sqlite3BuiltinFunctions)[uVar6];
    if (lVar8 != 0) {
      lVar9 = lVar8;
LAB_0103146c:
      pbVar10 = *(byte **)(lVar9 + 0x38);
      pbVar12 = pcVar13;
      do {
        bVar1 = *pbVar10;
        if (bVar1 == *pbVar12) {
          if (bVar1 == 0) {
            *(undefined8 *)(&DAT_01119de8 + lVar2) = *(undefined8 *)(lVar9 + 0x10);
            *(undefined **)(lVar9 + 0x10) = &sqlite3WindowFunctions_aWindowFuncs + lVar2;
            goto LAB_01031420;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) goto LAB_010314a8;
        pbVar10 = pbVar10 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
LAB_010314b0:
    *(undefined8 *)(&DAT_01119de8 + lVar2) = 0;
    *(long *)(&DAT_01119e18 + lVar2) = lVar8;
    (&sqlite3BuiltinFunctions)[uVar6] = &sqlite3WindowFunctions_aWindowFuncs + lVar2;
LAB_01031420:
    lVar14 = lVar14 + 1;
  } while (lVar14 != 0xf);
  lVar14 = 0;
  do {
    lVar2 = lVar14 * 0x48;
    pcVar13 = (&PTR_s_julianday_0111a248)[lVar14 * 9];
    if (pcVar13 == (c_char *)0x0) {
      uVar6 = 0;
    }
    else {
      uVar4 = strlen(pcVar13);
      uVar6 = (uint)uVar4 & 0x3fffffff;
    }
    uVar6 = (uVar6 + *pcVar13) % 0x17;
    lVar8 = (&sqlite3BuiltinFunctions)[uVar6];
    if (lVar8 != 0) {
      lVar9 = lVar8;
LAB_01031538:
      pbVar10 = *(byte **)(lVar9 + 0x38);
      pbVar12 = pcVar13;
      do {
        bVar1 = *pbVar10;
        if (bVar1 == *pbVar12) {
          if (bVar1 == 0) {
            *(undefined8 *)(&DAT_0111a220 + lVar2) = *(undefined8 *)(lVar9 + 0x10);
            *(undefined **)(lVar9 + 0x10) = &sqlite3RegisterDateTimeFunctions_aDateTimeFuncs + lVar2
            ;
            goto LAB_010314ec;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) goto LAB_01031574;
        pbVar10 = pbVar10 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
LAB_0103157c:
    *(undefined8 *)(&DAT_0111a220 + lVar2) = 0;
    *(long *)(&DAT_0111a250 + lVar2) = lVar8;
    (&sqlite3BuiltinFunctions)[uVar6] = &sqlite3RegisterDateTimeFunctions_aDateTimeFuncs + lVar2;
LAB_010314ec:
    lVar14 = lVar14 + 1;
  } while (lVar14 != 8);
  lVar14 = 0;
  do {
    lVar2 = lVar14 * 0x48;
    pcVar13 = (&PTR_s_implies_nonnull_row_01118a60)[lVar14 * 9];
    if (pcVar13 == (c_char *)0x0) {
      uVar6 = 0;
    }
    else {
      uVar4 = strlen(pcVar13);
      uVar6 = (uint)uVar4 & 0x3fffffff;
    }
    uVar6 = (uVar6 + *pcVar13) % 0x17;
    lVar8 = (&sqlite3BuiltinFunctions)[uVar6];
    if (lVar8 != 0) {
      lVar9 = lVar8;
LAB_01031604:
      pbVar10 = *(byte **)(lVar9 + 0x38);
      pbVar12 = pcVar13;
      do {
        bVar1 = *pbVar10;
        if (bVar1 == *pbVar12) {
          if (bVar1 == 0) {
            *(undefined8 *)(&DAT_01118a38 + lVar2) = *(undefined8 *)(lVar9 + 0x10);
            *(undefined **)(lVar9 + 0x10) = &sqlite3RegisterBuiltinFunctions_aBuiltinFunc + lVar2;
            goto LAB_010315b8;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) goto LAB_01031640;
        pbVar10 = pbVar10 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
LAB_01031648:
    *(undefined8 *)(&DAT_01118a38 + lVar2) = 0;
    *(long *)(&DAT_01118a68 + lVar2) = lVar8;
    (&sqlite3BuiltinFunctions)[uVar6] = &sqlite3RegisterBuiltinFunctions_aBuiltinFunc + lVar2;
LAB_010315b8:
    lVar14 = lVar14 + 1;
  } while (lVar14 != 0x41);
  if (DAT_011186ac == 0) {
    if (DAT_01118600 == (code *)0x0) {
      sqlite3_config(0x12,sqlite3PCacheSetDefault_defaultMethods);
    }
    uVar5 = (*DAT_01118600)(DAT_011185f8);
    if ((int)uVar5 == 0) goto LAB_01031664;
  }
  else {
LAB_01031664:
    DAT_011186ac = 1;
    iVar3 = sqlite3_initialize();
    if ((iVar3 == 0) && (lVar14 = sqlite3Malloc(10), lVar14 != 0)) {
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)();
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar14);
      sqlite3_os_init();
      iVar3 = sqlite3_initialize();
      if ((iVar3 == 0) && (vfsList != 0)) {
        memdb_vfs._4_4_ = *(uint *)(vfsList + 4);
        memdb_vfs._32_8_ = vfsList;
        if ((uint)memdb_vfs._4_4_ < 0x19) {
          memdb_vfs._4_4_ = 0x18;
        }
        uVar5 = sqlite3_vfs_register(memdb_vfs,0);
        if ((int)uVar5 == 0) {
          if (pcache1_g._80_4_ != 0) {
            iVar3 = 0;
            if (DAT_01118680 != (long *)0x0) {
              iVar3 = DAT_0111868c;
            }
            pcache1_g._92_4_ = 0;
            if (iVar3 != 0) {
              pcache1_g._92_4_ = DAT_01118688 & 0xfffffff8;
            }
            pcache1_g._96_4_ = iVar3;
            pcache1_g._136_4_ = iVar3;
            if (iVar3 < 0x5b) {
              pcache1_g._104_8_ = DAT_01118680;
              pcache1_g._100_4_ = iVar3 / 10 + 1;
              pcache1_g._128_8_ = 0;
              pcache1_g._140_4_ = 0;
              pcache1_g._112_8_ = DAT_01118680;
              if (iVar3 == 0) goto LAB_010318d4;
            }
            else {
              pcache1_g._100_4_ = 10;
            }
            pcache1_g._140_4_ = 0;
            pcache1_g._104_8_ = DAT_01118680;
            lVar14 = (long)(int)pcache1_g._92_4_;
            pcache1_g._112_8_ = DAT_01118680;
            plVar11 = (long *)0;
            do {
              plVar7 = (long *)pcache1_g._112_8_;
              iVar3 = iVar3 + -1;
              *plVar7 = (long)plVar11;
              pcache1_g._112_8_ = (long)plVar7 + lVar14;
              plVar11 = plVar7;
            } while (iVar3 != 0);
            pcache1_g._128_8_ = pcache1_g._112_8_ - lVar14;
          }
LAB_010318d4:
          uVar5 = 0;
          DAT_0111869c = 1;
        }
      }
      else {
        uVar5 = 1;
      }
    }
    else {
      uVar5 = 7;
    }
  }
  DAT_011186a0 = 0;
LAB_010317b0:
  if (DAT_011186b0 + -1 == 0 || DAT_011186b0 < 1) {
    DAT_011186b8 = 0;
  }
  DAT_011186b0 = DAT_011186b0 + -1;
  return uVar5;
LAB_010313d4:
  lVar9 = *(long *)(lVar9 + 0x40);
  if (lVar9 == 0) goto LAB_010313dc;
  goto LAB_01031398;
LAB_010314a8:
  lVar9 = *(long *)(lVar9 + 0x40);
  if (lVar9 == 0) goto LAB_010314b0;
  goto LAB_0103146c;
LAB_01031574:
  lVar9 = *(long *)(lVar9 + 0x40);
  if (lVar9 == 0) goto LAB_0103157c;
  goto LAB_01031538;
LAB_01031640:
  lVar9 = *(long *)(lVar9 + 0x40);
  if (lVar9 == 0) goto LAB_01031648;
  goto LAB_01031604;
}

