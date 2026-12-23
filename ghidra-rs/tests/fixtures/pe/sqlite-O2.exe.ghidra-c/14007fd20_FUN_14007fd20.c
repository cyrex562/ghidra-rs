
char * FUN_14007fd20(longlong param_1,char *param_2,int param_3,undefined8 *param_4)

{
  uint uVar1;
  uint uVar2;
  char *pcVar3;
  undefined8 *puVar4;
  char *pcVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  char *local_48;
  
  if (param_4 == (undefined8 *)0x0) {
    uVar9 = FUN_140080050(param_2,param_3);
    pcVar3 = (char *)FUN_14001cfd0(param_1,(ulonglong)uVar9);
    uVar9 = 0;
  }
  else {
    pcVar3 = (char *)*param_4;
    uVar9 = 0x8000000;
  }
  if (pcVar3 != (char *)0x0) {
    uVar8 = 0x48;
    if ((((param_3 != 0) && (*param_2 != -0x4f)) && ((param_2[7] & 1U) == 0)) &&
       ((uVar8 = 0x202c, *(longlong *)(param_2 + 0x10) == 0 &&
        (uVar8 = 0x202c, *(longlong *)(param_2 + 0x20) == 0)))) {
      uVar8 = 0x4010;
    }
    uVar2 = *(uint *)(param_2 + 4);
    uVar1 = 0;
    if (((uVar2 & 0x400) == 0) && (*(longlong *)(param_2 + 8) != 0)) {
      uVar1 = FUN_1400d1d60(*(longlong *)(param_2 + 8));
      uVar1 = (uVar1 & 0x3fffffff) + 1;
    }
    if (param_3 == 0) {
      uVar6 = 0x2c;
      if ((uVar2 & 0x2000) == 0) {
        uVar6 = 0x48;
      }
      uVar7 = 0x10;
      if ((uVar2 & 0x4000) == 0) {
        uVar7 = (ulonglong)uVar6;
      }
      FUN_1400d2d90((undefined8 *)pcVar3,(undefined8 *)param_2,uVar7);
      if ((uint)uVar7 < 0x48) {
        FUN_1400d1de0((undefined1 (*) [16])(pcVar3 + uVar7),0,0x48 - uVar7);
      }
    }
    else {
      FUN_1400d2d90((undefined8 *)pcVar3,(undefined8 *)param_2,(ulonglong)(uVar8 & 0x7c));
    }
    uVar9 = uVar8 & 0x6000 | uVar9 | *(uint *)(pcVar3 + 4) & 0xf7fe9fff;
    *(uint *)(pcVar3 + 4) = uVar9;
    if (uVar1 != 0) {
      *(char **)(pcVar3 + 8) = pcVar3 + (uVar8 & 0x7c);
      FUN_1400d2d90((undefined8 *)(pcVar3 + (uVar8 & 0x7c)),*(undefined8 **)(param_2 + 8),
                    (ulonglong)uVar1);
      uVar9 = *(uint *)(pcVar3 + 4);
    }
    if (((uVar9 | *(uint *)(param_2 + 4)) & 0x804000) == 0) {
      if ((*(uint *)(param_2 + 4) & 0x800) == 0) {
        puVar4 = FUN_14007f0d0(param_1,*(int **)(param_2 + 0x20),param_3);
      }
      else {
        puVar4 = (undefined8 *)
                 FUN_14007ee00(param_1,(undefined1 *)*(int **)(param_2 + 0x20),param_3);
      }
      *(undefined8 **)(pcVar3 + 0x20) = puVar4;
    }
    uVar9 = *(uint *)(pcVar3 + 4);
    if ((uVar9 & 0x1006000) == 0) {
      if ((*(ushort *)(param_2 + 5) & 0x8040) == 0) {
        pcVar5 = *(char **)(param_2 + 0x10);
        if (*pcVar3 != -0x4f) {
          if (pcVar5 == (char *)0x0) {
            pcVar5 = (char *)0x0;
          }
          else {
            pcVar5 = FUN_14007fd20(param_1,pcVar5,0,(undefined8 *)0x0);
          }
        }
        *(char **)(pcVar3 + 0x10) = pcVar5;
        if (*(char **)(param_2 + 0x18) == (char *)0x0) {
          pcVar5 = (char *)0x0;
        }
        else {
          pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x18),0,(undefined8 *)0x0);
        }
        *(char **)(pcVar3 + 0x18) = pcVar5;
      }
    }
    else {
      if (param_3 == 0) {
        uVar8 = *(uint *)(param_2 + 4);
        iVar10 = 0x48;
      }
      else {
        uVar8 = *(uint *)(param_2 + 4);
        iVar10 = 0x48;
        if ((((uVar8 & 0x1000000) == 0 && *param_2 != -0x4f) &&
            (iVar10 = 0x2c, *(longlong *)(param_2 + 0x10) == 0)) &&
           (iVar10 = 0x2c, *(longlong *)(param_2 + 0x20) == 0)) {
          iVar10 = 0x10;
        }
      }
      if (((uVar8 & 0x400) == 0) && (*(longlong *)(param_2 + 8) != 0)) {
        uVar2 = FUN_1400d1d60(*(longlong *)(param_2 + 8));
        iVar10 = iVar10 + (uVar2 & 0x3fffffff) + 1;
      }
      local_48 = pcVar3 + (iVar10 + 7U & 0xfffffff8);
      if ((uVar9 & 0x804000) == 0) {
        if (*(char **)(param_2 + 0x10) == (char *)0x0) {
          pcVar5 = (char *)0x0;
        }
        else {
          pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x10),1,&local_48);
        }
        *(char **)(pcVar3 + 0x10) = pcVar5;
        if (*(char **)(param_2 + 0x18) == (char *)0x0) {
          pcVar5 = (char *)0x0;
        }
        else {
          pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x18),1,&local_48);
        }
        *(char **)(pcVar3 + 0x18) = pcVar5;
        uVar8 = *(uint *)(param_2 + 4);
      }
      if ((uVar8 & 0x1000000) != 0) {
        puVar4 = FUN_14007f8f0(param_1,pcVar3,*(undefined8 **)(param_2 + 0x40));
        *(undefined8 **)(pcVar3 + 0x40) = puVar4;
      }
      if (param_4 != (undefined8 *)0x0) {
        *param_4 = local_48;
      }
    }
  }
  return pcVar3;
}

