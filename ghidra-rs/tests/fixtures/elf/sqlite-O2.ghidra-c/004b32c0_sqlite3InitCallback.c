
undefined8 sqlite3InitCallback(long *param_1,undefined8 param_2,long param_3)

{
  undefined1 uVar1;
  uint uVar2;
  long lVar3;
  byte *pbVar4;
  long lVar5;
  int iVar6;
  long lVar7;
  undefined8 uVar8;
  long lVar9;
  long in_FS_OFFSET;
  undefined8 local_28;
  long local_20;
  
  lVar5 = param_1[2];
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  lVar7 = *param_1;
  *(uint *)(lVar7 + 0x2c) = *(uint *)(lVar7 + 0x2c) | 0x40;
  if (param_3 != 0) {
    *(int *)((long)param_1 + 0x1c) = *(int *)((long)param_1 + 0x1c) + 1;
    if (*(char *)(lVar7 + 99) != '\0') {
      corruptSchema(param_1,param_3,0);
      uVar8 = 1;
      goto LAB_004b3347;
    }
    lVar3 = *(long *)(param_3 + 0x18);
    if (lVar3 != 0) {
      pbVar4 = *(byte **)(param_3 + 0x20);
      if (pbVar4 == (byte *)0x0) {
        lVar9 = *(long *)(param_3 + 8);
        if (lVar9 != 0) {
LAB_004b3371:
          lVar7 = sqlite3FindIndex(lVar7,lVar9,
                                   *(undefined8 *)
                                    ((long)(int)lVar5 * 0x20 + *(long *)(lVar7 + 0x20)));
          if (lVar7 == 0) {
            corruptSchema(param_1,param_3,"orphan index");
          }
          else {
            iVar6 = sqlite3GetUInt32(lVar3,lVar7 + 0x58);
            if (((iVar6 == 0) || (uVar2 = *(uint *)(lVar7 + 0x58), uVar2 < 2)) ||
               (*(uint *)(param_1 + 4) < uVar2)) {
LAB_004b33be:
              if (DAT_004d9169 != '\0') {
                corruptSchema(param_1,param_3,"invalid rootpage");
              }
            }
            else {
              for (lVar5 = *(long *)(*(long *)(lVar7 + 0x18) + 0x10); lVar5 != 0;
                  lVar5 = *(long *)(lVar5 + 0x28)) {
                if ((*(uint *)(lVar5 + 0x58) == uVar2) && (lVar7 != lVar5)) goto LAB_004b33be;
              }
            }
          }
          goto LAB_004b3345;
        }
      }
      else {
        if ((sqlite3UpperToLower[*pbVar4] == 'c') && (sqlite3UpperToLower[pbVar4[1]] == 'r')) {
          uVar1 = *(undefined1 *)(lVar7 + 0xc4);
          *(char *)(lVar7 + 0xc4) = (char)lVar5;
          iVar6 = sqlite3GetUInt32(lVar3,lVar7 + 0xc0);
          if (((iVar6 == 0) ||
              ((*(uint *)(param_1 + 4) < *(uint *)(lVar7 + 0xc0) && (*(uint *)(param_1 + 4) != 0))))
             && (DAT_004d9169 != '\0')) {
            corruptSchema(param_1,param_3,"invalid rootpage");
          }
          uVar8 = *(undefined8 *)(param_3 + 0x20);
          local_28 = 0;
          *(byte *)(lVar7 + 0xc6) = *(byte *)(lVar7 + 0xc6) & 0xfe;
          *(long *)(lVar7 + 200) = param_3;
          sqlite3Prepare(lVar7,uVar8,0xffffffff,0,0,&local_28);
          iVar6 = *(int *)(lVar7 + 0x50);
          *(undefined1 *)(lVar7 + 0xc4) = uVar1;
          if ((iVar6 != 0) && ((*(byte *)(lVar7 + 0xc6) & 1) == 0)) {
            if (*(int *)((long)param_1 + 0x14) < iVar6) {
              *(int *)((long)param_1 + 0x14) = iVar6;
            }
            if (iVar6 == 7) {
              sqlite3OomFault(lVar7);
            }
            else if ((iVar6 != 9) && ((char)iVar6 != '\x06')) {
              uVar8 = sqlite3_errmsg(lVar7);
              corruptSchema(param_1,param_3,uVar8);
            }
          }
          *(undefined ***)(lVar7 + 200) = &sqlite3StdType;
          sqlite3_finalize(local_28);
          goto LAB_004b3345;
        }
        lVar9 = *(long *)(param_3 + 8);
        if ((lVar9 != 0) && (*pbVar4 == 0)) goto LAB_004b3371;
      }
    }
    corruptSchema(param_1,param_3,0);
  }
LAB_004b3345:
  uVar8 = 0;
LAB_004b3347:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar8;
}

