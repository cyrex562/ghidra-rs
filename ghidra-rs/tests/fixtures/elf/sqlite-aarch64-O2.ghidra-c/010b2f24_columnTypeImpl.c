
c_char * columnTypeImpl(undefined8 *param_1,char *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  uint uVar3;
  short sVar4;
  c_char *pcVar5;
  usize uVar6;
  undefined8 uVar7;
  long lVar8;
  ulong uVar9;
  long lVar10;
  uint *puVar11;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 *local_40;
  
  if (*param_2 == -0x77) {
    local_58 = *param_1;
    local_50 = *(undefined8 *)(*(long *)(param_2 + 0x20) + 0x28);
    uVar7 = *(undefined8 *)(*(long *)(*(long *)(param_2 + 0x20) + 0x20) + 8);
    local_40 = param_1;
LAB_010b2ff8:
    pcVar5 = (c_char *)columnTypeImpl(&local_58,uVar7);
  }
  else {
    if (*param_2 == -0x5a) {
      sVar4 = *(short *)(param_2 + 0x30);
      lVar10 = 0;
      do {
        puVar11 = (uint *)param_1[1] + 0x12;
        uVar3 = *(uint *)param_1[1];
        uVar9 = (ulong)uVar3;
        if (0 < (int)uVar3) {
          do {
            if (*puVar11 == *(uint *)(param_2 + 0x2c)) {
              lVar8 = *(long *)(puVar11 + -8);
              lVar10 = *(long *)(puVar11 + -6);
              goto joined_r0x010b2f98;
            }
            uVar9 = uVar9 - 1;
            puVar11 = puVar11 + 0x1c;
          } while (uVar9 != 0);
        }
        param_1 = (undefined8 *)param_1[3];
        lVar8 = 0;
joined_r0x010b2f98:
      } while ((param_1 != (undefined8 *)0x0) && (lVar8 == 0));
      if (lVar8 == 0) {
        return (c_char *)0x0;
      }
      if (lVar10 != 0) {
        if (sVar4 < 0) {
          return (c_char *)0x0;
        }
        iVar2 = **(int **)(lVar10 + 0x20);
        if (iVar2 == sVar4 || iVar2 < sVar4) {
          return (c_char *)0x0;
        }
        local_50 = *(undefined8 *)(lVar10 + 0x28);
        uVar7 = *(undefined8 *)(*(int **)(lVar10 + 0x20) + ((long)sVar4 & 0xffffffffU) * 6 + 2);
        local_58 = *param_1;
        local_40 = param_1;
        goto LAB_010b2ff8;
      }
      if (sVar4 < 0) {
        return (c_char *)"INTEGER";
      }
      puVar1 = (undefined8 *)(*(long *)(lVar8 + 8) + ((long)sVar4 & 0xffffffffU) * 0x10);
      if ((*(ushort *)((long)puVar1 + 0xe) >> 2 & 1) != 0) {
        pcVar5 = (c_char *)*puVar1;
        uVar6 = strlen(pcVar5);
        return pcVar5 + uVar6 + 1;
      }
      if (*(byte *)(puVar1 + 1) >> 4 != 0) {
        return (&sqlite3StdType)[(*(byte *)(puVar1 + 1) >> 4) - 1];
      }
    }
    pcVar5 = (c_char *)0x0;
  }
  return pcVar5;
}

