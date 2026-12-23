
int sqlite3_deserialize(long param_1,long param_2,long param_3,undefined8 param_4,long param_5,
                       uint param_6)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  undefined8 *puVar6;
  long lVar7;
  uint uVar8;
  ulong uVar9;
  undefined8 local_48;
  
  if ((param_2 == 0) && (param_2 = **(long **)(param_1 + 0x20), param_2 == 0)) {
LAB_01038584:
    uVar8 = 0xffffffff;
  }
  else {
    uVar8 = *(int *)(param_1 + 0x28) - 1;
    uVar9 = (ulong)uVar8;
    if (0 < *(int *)(param_1 + 0x28)) {
      plVar5 = (long *)(*(long *)(param_1 + 0x20) + uVar9 * 0x20);
      do {
        uVar8 = (uint)uVar9;
        if (*plVar5 != 0) {
          lVar7 = 0;
          do {
            bVar1 = *(byte *)(*plVar5 + lVar7);
            if (bVar1 == *(byte *)(param_2 + lVar7)) {
              if (bVar1 == 0) goto LAB_01038588;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar7)])
            break;
            lVar7 = lVar7 + 1;
          } while( true );
        }
        if (uVar8 == 0) {
          lVar7 = 0;
          do {
            bVar1 = (&DAT_01002ed9)[lVar7];
            if (bVar1 == *(byte *)(param_2 + lVar7)) {
              if (bVar1 == 0) {
                uVar8 = 0;
                goto LAB_010385a8;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar7)])
            break;
            lVar7 = lVar7 + 1;
          } while( true );
        }
        plVar5 = plVar5 + -4;
        uVar9 = (ulong)(uVar8 - 1);
      } while (0 < (int)uVar8);
      goto LAB_01038584;
    }
  }
LAB_01038588:
  if (((int)uVar8 < 2) && (uVar8 != 0)) {
    iVar2 = 1;
    sqlite3_finalize(0);
  }
  else {
LAB_010385a8:
    lVar7 = sqlite3_mprintf("ATTACH x AS %Q");
    if (lVar7 == 0) {
      iVar2 = 7;
      local_48 = 0;
    }
    else {
      iVar2 = sqlite3LockAndPrepare(param_1,lVar7,0xffffffff,0x80,0,&local_48,0);
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(lVar7);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar7);
      if (iVar2 == 0) {
        *(char *)(param_1 + 0xc4) = (char)uVar8;
        *(byte *)(param_1 + 0xc6) = *(byte *)(param_1 + 0xc6) | 4;
        iVar2 = sqlite3_step();
        *(byte *)(param_1 + 0xc6) = *(byte *)(param_1 + 0xc6) & 0xfb;
        if ((iVar2 == 0x65) &&
           (lVar4 = memdbFromDbSchema(param_1,param_2), lVar7 = DAT_011186d0, lVar4 != 0)) {
          puVar6 = *(undefined8 **)(lVar4 + 8);
          iVar2 = 0;
          *puVar6 = param_4;
          puVar6[1] = param_5;
          *(uint *)((long)puVar6 + 0x2c) = param_6;
          if (param_5 <= lVar7) {
            param_5 = lVar7;
          }
          puVar6[2] = param_5;
          puVar6[3] = param_3;
          param_3 = 0;
        }
        else {
          iVar2 = 1;
        }
        sqlite3_finalize(local_48);
        goto joined_r0x010386b0;
      }
    }
    sqlite3_finalize(local_48);
  }
joined_r0x010386b0:
  if (((param_6 & 1) != 0) && (param_3 != 0)) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(param_3);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_3);
  }
  return iVar2;
}

