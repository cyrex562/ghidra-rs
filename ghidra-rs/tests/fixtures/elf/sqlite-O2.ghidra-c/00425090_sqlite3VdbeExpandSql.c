
/* WARNING: Type propagation algorithm not settling */

long sqlite3VdbeExpandSql(ulong *param_1,char *param_2)

{
  undefined1 *puVar1;
  char cVar2;
  ushort uVar3;
  undefined1 auVar4 [16];
  int iVar5;
  int iVar6;
  ulong uVar7;
  size_t sVar8;
  long lVar9;
  undefined8 *puVar10;
  uint uVar11;
  char *pcVar12;
  char *pcVar13;
  long in_FS_OFFSET;
  int local_bc;
  int local_a0;
  int local_9c;
  undefined1 local_98 [16];
  uint local_88;
  int local_84;
  uint local_80;
  ushort local_7c;
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  uVar7 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_a0 = 0;
  local_84 = *(int *)(uVar7 + 0x88);
  local_88 = 0;
  local_80 = 0;
  local_7c = 0;
  local_98 = (undefined1  [16])0x0;
  if (*(int *)(uVar7 + 0xdc) < 2) {
    if ((short)param_1[4] == 0) {
      sVar8 = strlen(param_2);
      enlargeAndAppend(local_98,param_2,(uint)sVar8 & 0x3fffffff);
    }
    else {
      local_bc = 1;
      if (*param_2 == '\0') goto LAB_004253cf;
LAB_00425250:
      do {
        iVar6 = 0;
        pcVar13 = param_2;
        while (iVar5 = sqlite3GetToken(pcVar13,&local_9c), local_9c != 0x9b) {
          iVar6 = iVar6 + iVar5;
          pcVar13 = pcVar13 + iVar5;
          if (*pcVar13 == '\0') {
            sqlite3_str_append(local_98,param_2,iVar6);
            goto LAB_004251b6;
          }
        }
        sqlite3_str_append(local_98,param_2,iVar6);
        pcVar13 = param_2 + iVar6;
        if (iVar5 == 0) break;
        param_2 = pcVar13 + iVar5;
        if (*pcVar13 == '?') {
          if (1 < iVar5) {
            sqlite3GetInt32(pcVar13 + 1,&local_a0);
            goto LAB_0042540a;
          }
          local_a0 = local_bc;
LAB_004252c9:
          local_bc = local_a0 + 1;
        }
        else {
          local_a0 = sqlite3VListNameToNum(param_1[0x17],pcVar13,iVar5);
LAB_0042540a:
          if (local_bc <= local_a0) goto LAB_004252c9;
        }
        puVar10 = (undefined8 *)(((long)local_a0 + -1) * 0x38 + param_1[0x11]);
        uVar3 = *(ushort *)(puVar10 + 1);
        if ((uVar3 & 1) == 0) {
          if ((uVar3 & 0x24) == 0) {
            if ((uVar3 & 8) == 0) {
              if ((uVar3 & 2) == 0) {
                if ((uVar3 & 0x4000) == 0) {
                  if (local_80 + 2 < local_88) {
                    *(undefined2 *)((ulong)local_80 + local_98._8_8_) = 0x2778;
                    local_80 = local_80 + 2;
                  }
                  else {
                    enlargeAndAppend(local_98,"x\'",2);
                  }
                  iVar6 = *(int *)((long)puVar10 + 0xc);
                  lVar9 = 0;
                  if (0 < iVar6) {
                    do {
                      puVar1 = (undefined1 *)(puVar10[2] + lVar9);
                      lVar9 = lVar9 + 1;
                      sqlite3_str_appendf(local_98,&DAT_004b719d,*puVar1);
                    } while (lVar9 != iVar6);
                  }
                  if (local_80 + 1 < local_88) {
                    *(undefined1 *)((ulong)local_80 + local_98._8_8_) = 0x27;
                    local_80 = local_80 + 1;
                  }
                  else {
                    enlargeAndAppend(local_98,"\'",1);
                  }
                  goto LAB_004253b5;
                }
                sqlite3_str_appendf(local_98,"zeroblob(%d)",*(undefined4 *)puVar10);
                cVar2 = *param_2;
              }
              else if (*(char *)(uVar7 + 0x60) == '\x01') {
                sqlite3_str_appendf(local_98,"\'%.*q\'",*(undefined4 *)((long)puVar10 + 0xc),
                                    puVar10[2]);
                cVar2 = *param_2;
              }
              else {
                local_48 = 0;
                local_78 = (undefined1  [16])0x0;
                local_68 = (undefined1  [16])0x0;
                auVar4._8_8_ = 0;
                auVar4._0_8_ = uVar7;
                local_58 = auVar4 << 0x40;
                sqlite3VdbeMemSetStr
                          (local_78,puVar10[2],(long)*(int *)((long)puVar10 + 0xc),
                           *(char *)(uVar7 + 0x60),0);
                if ((((local_78[8] & 2) != 0) && (local_78[10] != '\x01')) &&
                   (iVar6 = sqlite3VdbeMemTranslate(local_78,1), iVar6 == 7)) {
                  local_7c = CONCAT11(local_7c._1_1_,7);
                  local_88 = 0;
                }
                sqlite3_str_appendf(local_98,"\'%.*q\'",local_78._12_4_,local_68._0_8_);
                if (((local_78[9] & 0x24) != 0) || (local_58._0_4_ != 0)) {
                  vdbeMemClear(local_78);
                }
LAB_004253b5:
                cVar2 = *param_2;
              }
            }
            else {
              sqlite3_str_appendf(*puVar10,local_98,"%!.15g");
              cVar2 = *param_2;
            }
          }
          else {
            sqlite3_str_appendf(local_98,"%lld",*puVar10);
            cVar2 = *param_2;
          }
joined_r0x00425468:
          if (cVar2 == '\0') break;
          goto LAB_00425250;
        }
        uVar11 = local_80 + 4;
        if (local_88 <= uVar11) {
          enlargeAndAppend(local_98,"NULL",4);
          cVar2 = *param_2;
          goto joined_r0x00425468;
        }
        *(undefined4 *)((ulong)local_80 + local_98._8_8_) = 0x4c4c554e;
        local_80 = uVar11;
      } while (*param_2 != '\0');
    }
LAB_004251b6:
    if ((char)local_7c == '\0') {
      if (local_98._8_8_ != 0) {
        *(undefined1 *)(local_98._8_8_ + (ulong)local_80) = 0;
        if ((local_84 == 0) || ((local_7c & 0x400) != 0)) {
          lVar9 = local_98._8_8_;
        }
        else {
          lVar9 = strAccumFinishRealloc(local_98);
        }
        goto LAB_004251e4;
      }
    }
    else if (((local_7c & 0x400) != 0) && (local_98._8_8_ != 0)) {
      sqlite3DbFreeNN(local_98._0_8_);
      lVar9 = 0;
      goto LAB_004251e4;
    }
  }
  else if (*param_2 != '\0') {
    uVar7 = 0;
    do {
      pcVar13 = param_2;
      do {
        pcVar12 = pcVar13 + 1;
        if (*pcVar13 == '\n') break;
        pcVar13 = pcVar12;
      } while (*pcVar12 != '\0');
      uVar11 = (int)uVar7 + 3;
      if (uVar11 < local_88) {
        *(undefined2 *)(uVar7 + local_98._8_8_) = 0x2d2d;
        *(undefined1 *)((undefined2 *)(uVar7 + local_98._8_8_) + 1) = 0x20;
        local_80 = uVar11;
      }
      else {
        enlargeAndAppend(local_98,&DAT_004b717e,3);
      }
      sqlite3_str_append(local_98,param_2,(int)pcVar12 - (int)param_2);
      if (*pcVar12 == '\0') goto LAB_004251b6;
      uVar7 = (ulong)local_80;
      param_2 = pcVar12;
    } while( true );
  }
LAB_004253cf:
  lVar9 = 0;
LAB_004251e4:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar9;
}

