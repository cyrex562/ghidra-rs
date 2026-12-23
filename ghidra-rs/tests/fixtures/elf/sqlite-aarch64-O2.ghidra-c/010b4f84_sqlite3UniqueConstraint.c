
void sqlite3UniqueConstraint(long *param_1,int param_2,undefined8 *param_3)

{
  uint uVar1;
  long lVar2;
  usize uVar3;
  uint uVar4;
  undefined4 uVar5;
  ulong uVar6;
  long lVar7;
  uint uVar8;
  c_char *s;
  c_char *s_00;
  long *plVar9;
  ulong uVar10;
  long local_80;
  long local_78;
  uint local_70;
  int local_6c;
  uint local_68;
  undefined2 local_64;
  
  local_80 = *param_1;
  plVar9 = (long *)param_3[3];
  local_78 = 0;
  local_6c = *(int *)(local_80 + 0x88);
  local_70 = 0;
  local_68 = 0;
  local_64 = 0;
  if (param_3[10] == 0) {
    if (*(short *)((long)param_3 + 0x5e) != 0) {
      uVar10 = 0;
      do {
        s = *(c_char **)(plVar9[1] + (long)*(short *)(param_3[1] + uVar10 * 2) * 0x10);
        if (uVar10 == 0) {
LAB_010b5130:
          s_00 = (c_char *)*plVar9;
          if (s_00 != (c_char *)0x0) goto LAB_010b5138;
LAB_010b519c:
          uVar6 = (ulong)local_68;
          uVar8 = local_70;
          if (local_70 <= local_68) {
            uVar4 = 0;
            goto LAB_010b51b0;
          }
        }
        else {
          if (local_68 + 2 < local_70) {
            *(undefined2 *)(local_78 + (ulong)local_68) = 0x202c;
            local_68 = local_68 + 2;
            goto LAB_010b5130;
          }
          enlargeAndAppend(&local_80,&DAT_01006042,2);
          s_00 = (c_char *)*plVar9;
          if (s_00 == (c_char *)0x0) goto LAB_010b519c;
LAB_010b5138:
          uVar3 = strlen(s_00);
          uVar8 = local_70;
          uVar6 = (ulong)local_68;
          uVar4 = (uint)uVar3 & 0x3fffffff;
          uVar1 = uVar4 + local_68;
          if (uVar1 < local_70) {
            if ((uVar3 & 0x3fffffff) != 0) {
              local_68 = uVar1;
              memcpyFast((____u8)(local_78 + uVar6),s_00,uVar3 & 0x3fffffff);
              uVar6 = (ulong)uVar1;
            }
          }
          else {
LAB_010b51b0:
            enlargeAndAppend(&local_80,s_00,uVar4);
            uVar6 = (ulong)local_68;
            uVar8 = local_70;
          }
        }
        uVar4 = (int)uVar6 + 1;
        if (uVar4 < uVar8) {
          *(undefined1 *)(local_78 + uVar6) = 0x2e;
          local_68 = uVar4;
          if (s != (c_char *)0x0) goto LAB_010b520c;
LAB_010b51e0:
          if (local_70 <= local_68) {
            uVar8 = 0;
            goto LAB_010b50d8;
          }
        }
        else {
          enlargeAndAppend(&local_80,&DAT_010050e4,1);
          if (s == (c_char *)0x0) goto LAB_010b51e0;
LAB_010b520c:
          uVar3 = strlen(s);
          uVar6 = (ulong)local_68;
          uVar8 = (uint)uVar3 & 0x3fffffff;
          if (uVar8 + local_68 < local_70) {
            if ((uVar3 & 0x3fffffff) != 0) {
              local_68 = uVar8 + local_68;
              memcpyFast((____u8)(local_78 + uVar6),s,uVar3 & 0x3fffffff);
            }
          }
          else {
LAB_010b50d8:
            enlargeAndAppend(&local_80,s,uVar8);
          }
        }
        uVar10 = uVar10 + 1;
      } while (uVar10 < *(ushort *)((long)param_3 + 0x5e));
    }
  }
  else {
    sqlite3_str_appendf(&local_80,"index \'%q\'",*param_3);
  }
  if (((local_78 == 0) || (*(undefined1 *)(local_78 + (ulong)local_68) = 0, local_6c == 0)) ||
     ((local_64._1_1_ >> 2 & 1) != 0)) {
    lVar2 = local_78;
  }
  else {
    lVar2 = strAccumFinishRealloc(&local_80);
  }
  lVar7 = param_1[2];
  uVar5 = 0x613;
  if ((*(ushort *)((long)param_3 + 99) & 3) != 2) {
    uVar5 = 0x813;
  }
  if (lVar7 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar7 = sqlite3VdbeCreate(param_1);
  }
  if (param_2 == 2) {
    if ((long *)param_1[0x14] != (long *)0x0) {
      param_1 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)param_1 + 0x21) = 1;
  }
  sqlite3VdbeAddOp4(lVar7,0x45,uVar5,param_2,0,lVar2,0xfffffff9);
  if (0 < (int)*(uint *)(lVar7 + 0x98)) {
    *(undefined2 *)(*(long *)(lVar7 + 0x90) + (ulong)*(uint *)(lVar7 + 0x98) * 0x18 + -0x16) = 2;
  }
  return;
}

