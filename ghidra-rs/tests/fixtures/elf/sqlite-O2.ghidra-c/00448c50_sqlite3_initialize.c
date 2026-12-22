
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: ram */

int sqlite3_initialize(void)

{
  uint uVar1;
  undefined1 *puVar2;
  long *plVar3;
  long *plVar4;
  int iVar5;
  int iVar6;
  undefined1 *puVar7;
  long *plVar8;
  long lVar9;
  long lVar10;
  uint uVar11;
  long *plVar12;
  undefined8 *puVar13;
  undefined1 *puVar14;
  byte bVar15;
  
  bVar15 = 0;
  if (DAT_004d92b4 != 0) {
    return 0;
  }
  DAT_004d92bc = 1;
  iVar5 = 0;
  if (DAT_004d92c0 == 0) {
    if (DAT_004d9180 == 0) {
      sqlite3_config(4,&defaultMethods_12);
    }
    mem0._0_8_ = 8;
    if (((DAT_004d9298 == (long *)0x0) || ((int)DAT_004d92a0 < 0x200)) || ((int)DAT_004d92a4 < 1)) {
      DAT_004d9298 = (long *)0x0;
      DAT_004d92a0 = 0;
    }
    iVar5 = (*DAT_004d91a8)(DAT_004d91b8);
    if (iVar5 != 0) {
      mem0._0_16_ = (undefined1  [16])0x0;
      mem0._16_16_ = (undefined1  [16])0x0;
      return iVar5;
    }
    iVar5 = DAT_004d92b4;
  }
  DAT_004d92c0 = 1;
  if (DAT_004d92d0 == 0) {
    DAT_004d92d0 = 8;
  }
  iVar6 = 0;
  if (iVar5 != 0 || _DAT_004d92b8 != 0) goto LAB_00448caf;
  _DAT_004d92b8 = 1;
  puVar13 = &sqlite3BuiltinFunctions;
  DAT_004d92c8 = DAT_004d92c8 + 1;
  for (lVar10 = 0x17; lVar10 != 0; lVar10 = lVar10 + -1) {
    *puVar13 = 0;
    puVar13 = puVar13 + (ulong)bVar15 * -2 + 1;
  }
  sqlite3InsertBuiltinFuncs(aAlterTableFuncs_10,5);
  sqlite3InsertBuiltinFuncs(aWindowFuncs_9,0xf);
  sqlite3InsertBuiltinFuncs(aDateTimeFuncs_8,8);
  sqlite3InsertBuiltinFuncs(aBuiltinFunc_11,0x41);
  if (DAT_004d92c4 == 0) {
    if (DAT_004d9218 == (code *)0x0) {
      sqlite3_config(0x12,defaultMethods_3);
    }
    iVar6 = (*DAT_004d9218)(DAT_004d9210);
    if (iVar6 == 0) goto LAB_00448dd5;
  }
  else {
LAB_00448dd5:
    DAT_004d92c4 = 1;
    iVar5 = sqlite3_initialize();
    if ((iVar5 == 0) && (lVar10 = sqlite3Malloc(10), lVar10 != 0)) {
      sqlite3_free(lVar10);
      sqlite3_os_init();
      iVar5 = sqlite3_initialize();
      if ((iVar5 == 0) && (vfsList != (undefined1 *)0x0)) {
        memdb_vfs._4_4_ = *(undefined4 *)(vfsList + 4);
        memdb_vfs._32_8_ = vfsList;
        if ((uint)memdb_vfs._4_4_ < 0x18) {
          memdb_vfs._4_4_ = 0x18;
        }
        iVar6 = sqlite3_initialize();
        puVar14 = vfsList;
        if (iVar6 == 0) {
          if (vfsList == memdb_vfs) {
            vfsList = (undefined1 *)memdb_vfs._16_8_;
            puVar14 = (undefined1 *)memdb_vfs._16_8_;
            if (memdb_vfs._16_8_ != 0) goto LAB_00448e95;
LAB_0044905c:
            memdb_vfs._16_8_ = 0;
            vfsList = memdb_vfs;
          }
          else {
            if (vfsList == (undefined1 *)0x0) goto LAB_0044905c;
            puVar2 = vfsList;
            do {
              puVar7 = puVar2;
              puVar2 = *(undefined1 **)(puVar7 + 0x10);
              if (puVar2 == (undefined1 *)0x0) goto LAB_00448e95;
            } while (puVar2 != memdb_vfs);
            *(undefined8 *)(puVar7 + 0x10) = memdb_vfs._16_8_;
LAB_00448e95:
            memdb_vfs._16_8_ = *(undefined8 *)(puVar14 + 0x10);
            *(undefined1 **)(puVar14 + 0x10) = memdb_vfs;
          }
          plVar3 = DAT_004d9298;
          if (DAT_004db5b0 != 0) {
            if ((DAT_004d9298 == (long *)0x0) || (DAT_004d92a4 == 0)) {
              _DAT_004db5bc = 0;
              DAT_004db5c4 = 1;
              DAT_004db5c8 = DAT_004d9298;
              DAT_004db5e0 = (long *)0x0;
              _DAT_004db5e8 = 0;
              DAT_004db5d0 = DAT_004d9298;
            }
            else {
              uVar1 = DAT_004d92a4 - 1;
              DAT_004db5c4 = 10;
              _DAT_004db5bc = CONCAT44(DAT_004d92a4,DAT_004d92a0) & 0xfffffffffffffff8;
              if ((int)DAT_004d92a4 < 0x5b) {
                DAT_004db5c4 = (int)DAT_004d92a4 / 10 + 1;
              }
              lVar10 = (long)(int)(DAT_004d92a0 & 0xfffffff8);
              DAT_004db5c8 = DAT_004d9298;
              _DAT_004db5e8 = (ulong)DAT_004d92a4;
              plVar4 = DAT_004d9298;
              plVar12 = (long *)0x0;
              uVar11 = uVar1;
              while( true ) {
                plVar8 = plVar4;
                uVar11 = uVar11 - 1;
                *plVar8 = (long)plVar12;
                if (uVar11 == 0xffffffff) break;
                plVar4 = (long *)((long)plVar8 + lVar10);
                plVar12 = plVar8;
              }
              lVar9 = (ulong)uVar1 * lVar10;
              DAT_004db5e0 = (long *)((long)plVar3 + lVar9);
              DAT_004db5d0 = (long *)((long)plVar3 + lVar9 + lVar10);
            }
          }
          DAT_004d92b4 = 1;
        }
      }
      else {
        iVar6 = 1;
      }
    }
    else {
      iVar6 = 7;
    }
  }
  _DAT_004d92b8 = 0;
  DAT_004d92c8 = DAT_004d92c8 + -1;
LAB_00448caf:
  if (DAT_004d92c8 < 1) {
    DAT_004d92d0 = 0;
    return iVar6;
  }
  return iVar6;
}

