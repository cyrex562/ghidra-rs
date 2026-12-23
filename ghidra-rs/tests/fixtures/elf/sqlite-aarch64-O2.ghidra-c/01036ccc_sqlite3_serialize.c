
____u8 sqlite3_serialize(long param_1,long param_2,usize *param_3,ulong param_4)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  ____u8 puVar5;
  long *plVar6;
  undefined8 uVar7;
  ulong uVar8;
  long lVar9;
  code *pcVar10;
  long lVar11;
  undefined8 uVar12;
  long lVar13;
  long lVar14;
  usize uVar15;
  usize *puVar16;
  ____u8 dest;
  long local_60;
  undefined8 local_58;
  
  if (param_2 == 0) {
    param_2 = **(long **)(param_1 + 0x20);
    lVar4 = memdbFromDbSchema(param_1,param_2);
    if (param_2 != 0) goto LAB_01036d20;
LAB_01036f00:
    uVar8 = 0xffffffff;
  }
  else {
    lVar4 = memdbFromDbSchema(param_1);
LAB_01036d20:
    uVar8 = (ulong)(*(int *)(param_1 + 0x28) - 1);
    if (0 < *(int *)(param_1 + 0x28)) {
      plVar6 = (long *)(*(long *)(param_1 + 0x20) + uVar8 * 0x20);
      do {
        if (*plVar6 != 0) {
          lVar14 = 0;
          do {
            bVar1 = *(byte *)(*plVar6 + lVar14);
            if (bVar1 == *(byte *)(param_2 + lVar14)) {
              if (bVar1 == 0) goto joined_r0x01036f04;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar14)])
            break;
            lVar14 = lVar14 + 1;
          } while( true );
        }
        iVar2 = (int)uVar8;
        if (iVar2 == 0) {
          lVar14 = 0;
          do {
            bVar1 = (&DAT_01002ed9)[lVar14];
            if (bVar1 == *(byte *)(param_2 + lVar14)) {
              if (bVar1 == 0) {
                uVar8 = 0;
                goto joined_r0x01036f04;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar14)])
            break;
            lVar14 = lVar14 + 1;
          } while( true );
        }
        uVar8 = (ulong)(iVar2 - 1);
        plVar6 = plVar6 + -4;
      } while (0 < iVar2);
      goto LAB_01036f00;
    }
  }
joined_r0x01036f04:
  if (param_3 != (usize *)0x0) {
    *param_3 = 0xffffffffffffffff;
  }
  if ((int)uVar8 < 0) {
    return (____u8)0x0;
  }
  if (lVar4 != 0) {
    puVar16 = *(usize **)(lVar4 + 8);
    if (param_3 != (usize *)0x0) {
      *param_3 = *puVar16;
    }
    if ((param_4 & 1) != 0) {
      return (____u8)puVar16[3];
    }
    uVar15 = *puVar16;
    iVar2 = sqlite3_initialize();
    if (iVar2 != 0) {
      return (____u8)0x0;
    }
    puVar5 = (____u8)sqlite3Malloc(uVar15);
    if (puVar5 == (____u8)0x0) {
      return (____u8)0x0;
    }
    puVar5 = memcpyFast(puVar5,(____const_u8)puVar16[3],*puVar16);
    return puVar5;
  }
  lVar4 = *(long *)(*(long *)(param_1 + 0x20) + uVar8 * 0x20 + 8);
  if (lVar4 == 0) {
    return (____u8)0x0;
  }
  uVar15 = (usize)*(int *)(*(long *)(lVar4 + 8) + 0x34);
  lVar14 = sqlite3_mprintf("PRAGMA \"%w\".page_count",param_2);
  if (lVar14 == 0) {
    return (____u8)0x0;
  }
  iVar2 = sqlite3LockAndPrepare(param_1,lVar14,0xffffffff,0x80,0,&local_58,0);
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(lVar14);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(lVar14);
  if (iVar2 != 0) {
    return (____u8)0x0;
  }
  iVar2 = sqlite3_step(local_58);
  if (iVar2 == 100) {
    lVar14 = sqlite3_column_int64(local_58,0);
    if (param_3 != (usize *)0x0) {
      *param_3 = lVar14 * uVar15;
    }
    if ((((param_4 & 1) == 0) && (iVar2 = sqlite3_initialize(), iVar2 == 0)) &&
       (puVar5 = (____u8)sqlite3Malloc(lVar14 * uVar15), puVar5 != (____u8)0x0)) {
      iVar2 = sqlite3_column_int(local_58,0);
      if (0 < iVar2) {
        uVar8 = 1;
        lVar4 = **(long **)(lVar4 + 8);
        dest = puVar5;
        do {
          local_60 = 0;
          iVar3 = (**(code **)(lVar4 + 0x108))(lVar4,uVar8 & 0xffffffff,&local_60,0);
          lVar14 = local_60;
          if (iVar3 == 0) {
            memcpyFast(dest,*(____const_u8 *)(local_60 + 8),uVar15);
LAB_01036ffc:
            if ((*(ushort *)(lVar14 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease(lVar14);
            }
            else {
              lVar9 = *(long *)(lVar14 + 0x28);
              iVar3 = *(int *)(lVar14 + 0x30);
              uVar7 = *(undefined8 *)(lVar14 + 8);
              lVar11 = *(long *)(lVar9 + 0xc0);
              plVar6 = *(long **)(lVar9 + 0x48);
              lVar13 = *plVar6;
              uVar12 = *(undefined8 *)(lVar9 + 0xa8);
              *(int *)(lVar9 + 0x98) = *(int *)(lVar9 + 0x98) + -1;
              pcVar10 = *(code **)(lVar13 + 0x90);
              *(long *)(lVar9 + 0xa8) = lVar14;
              *(undefined8 *)(lVar14 + 0x20) = uVar12;
              (*pcVar10)(plVar6,lVar11 * (ulong)(iVar3 - 1),uVar7);
            }
          }
          else {
            fastMemset(dest,0,uVar15);
            lVar14 = local_60;
            if (local_60 != 0) goto LAB_01036ffc;
          }
          uVar8 = uVar8 + 1;
          dest = dest + uVar15;
        } while (iVar2 + 1 != uVar8);
      }
      goto LAB_01036f48;
    }
  }
  puVar5 = (____u8)0x0;
LAB_01036f48:
  sqlite3_finalize(local_58);
  return puVar5;
}

