
void insertCell(long param_1,int param_2,uint *param_3,int param_4,void *param_5,uint param_6,
               int *param_7)

{
  uint *__dest;
  undefined1 *puVar1;
  char *pcVar2;
  byte bVar3;
  long lVar4;
  int iVar5;
  ulong uVar6;
  long lVar7;
  undefined8 uVar8;
  undefined1 *puVar9;
  uint uVar10;
  uint uVar11;
  long in_FS_OFFSET;
  undefined1 local_70;
  int local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(char *)(param_1 + 0xc) == '\0') && (param_4 + 1 < *(int *)(param_1 + 0x14))) {
    iVar5 = sqlite3PagerWrite(*(undefined8 *)(param_1 + 0x70));
    if (iVar5 == 0) {
      local_44 = 0;
      lVar4 = *(long *)(param_1 + 0x50);
      uVar11 = (uint)*(ushort *)(param_1 + 0x12) + (uint)*(ushort *)(param_1 + 0x18) * 2;
      uVar6 = (ulong)*(byte *)(param_1 + 9);
      puVar9 = (undefined1 *)(lVar4 + 5 + uVar6);
      puVar1 = (undefined1 *)(lVar4 + 6 + uVar6);
      uVar10 = (uint)CONCAT11(*puVar9,*puVar1);
      if ((uVar11 <= uVar10) ||
         ((uVar10 == 0 && (uVar10 = 0x10000, *(int *)(*(long *)(param_1 + 0x48) + 0x38) == 0x10000))
         )) {
        if (((*(char *)(lVar4 + 2 + uVar6) == '\0') && (*(char *)(lVar4 + 1 + uVar6) == '\0')) ||
           (uVar10 <= uVar11 + 1)) {
LAB_00457ef9:
          if ((int)uVar10 < (int)(param_4 + 2 + uVar11)) {
            iVar5 = *(int *)(param_1 + 0x14) - (param_4 + 2);
            if (4 < iVar5) {
              iVar5 = 4;
            }
            iVar5 = defragmentPage(param_1,iVar5);
            if (iVar5 != 0) goto LAB_00457ec1;
            uVar10 = (CONCAT11(*puVar9,*puVar1) - 1 & 0xffff) + 1;
          }
          iVar5 = uVar10 - param_4;
          local_70 = (undefined1)((uint)iVar5 >> 8);
          *puVar9 = local_70;
          *puVar1 = (char)iVar5;
        }
        else {
          lVar7 = pageFindSlot(param_1,param_4,&local_44);
          if (lVar7 == 0) {
            iVar5 = local_44;
            if (local_44 != 0) goto LAB_00457ed0;
            goto LAB_00457ef9;
          }
          local_70 = (undefined1)((ulong)(lVar7 - lVar4) >> 8);
          iVar5 = (int)(lVar7 - lVar4);
          if (iVar5 <= (int)uVar11) {
            uVar8 = 0x106ba;
            goto LAB_00457ea2;
          }
        }
        __dest = (uint *)(lVar4 + iVar5);
        *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) - (param_4 + 2U & 0xffff);
        if (param_6 == 0) {
          memcpy(__dest,param_3,(long)param_4);
        }
        else {
          memcpy((void *)(lVar4 + 4 + (long)iVar5),param_3 + 1,(long)(param_4 + -4));
          *__dest = param_6 >> 0x18 | (param_6 & 0xff0000) >> 8 | (param_6 & 0xff00) << 8 |
                    param_6 << 0x18;
        }
        puVar9 = (undefined1 *)((long)(param_2 * 2) + *(long *)(param_1 + 0x60));
        memmove(puVar9 + 2,puVar9,(long)(int)(((uint)*(ushort *)(param_1 + 0x18) - param_2) * 2));
        *puVar9 = local_70;
        puVar9[1] = (char)iVar5;
        *(short *)(param_1 + 0x18) = *(short *)(param_1 + 0x18) + 1;
        pcVar2 = (char *)(lVar4 + 4 + (ulong)*(byte *)(param_1 + 9));
        *pcVar2 = *pcVar2 + '\x01';
        if (*pcVar2 == '\0') {
          pcVar2 = (char *)(lVar4 + 3 + (ulong)*(byte *)(param_1 + 9));
          *pcVar2 = *pcVar2 + '\x01';
        }
        if (*(char *)(*(long *)(param_1 + 0x48) + 0x21) != '\0') {
          if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
            ptrmapPutOvflPtr(param_1,param_1,param_3,param_7);
            return;
          }
          goto LAB_00458154;
        }
        goto LAB_00457dc3;
      }
      uVar8 = 0x106a8;
LAB_00457ea2:
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar8,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_00457ec1:
      iVar5 = 0xb;
    }
LAB_00457ed0:
    *param_7 = iVar5;
  }
  else {
    if (param_5 != (void *)0x0) {
      param_3 = memcpy(param_5,param_3,(long)param_4);
    }
    if (param_6 != 0) {
      *param_3 = param_6 >> 0x18 | (param_6 & 0xff0000) >> 8 | (param_6 & 0xff00) << 8 |
                 param_6 << 0x18;
    }
    bVar3 = *(byte *)(param_1 + 0xc);
    *(byte *)(param_1 + 0xc) = bVar3 + 1;
    *(uint **)(param_1 + 0x28 + (ulong)bVar3 * 8) = param_3;
    *(short *)(param_1 + 0x1c + (ulong)bVar3 * 2) = (short)param_2;
  }
LAB_00457dc3:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00458154:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

