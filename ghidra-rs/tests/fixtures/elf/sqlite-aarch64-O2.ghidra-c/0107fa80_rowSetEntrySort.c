
void rowSetEntrySort(long *param_1)

{
  long *plVar1;
  long *plVar2;
  long *plVar3;
  long **pplVar4;
  long *plVar5;
  uint uVar6;
  long lVar7;
  long lVar8;
  long *local_170 [41];
  long lStack_28;
  long *local_20;
  
  local_170[1] = (long *)0x0;
  local_170[0] = (long *)0x0;
  local_170[3] = (long *)0x0;
  local_170[2] = (long *)0x0;
  local_170[5] = (long *)0x0;
  local_170[4] = (long *)0x0;
  local_170[7] = (long *)0x0;
  local_170[6] = (long *)0x0;
  local_170[9] = (long *)0x0;
  local_170[8] = (long *)0x0;
  local_170[0xb] = (long *)0x0;
  local_170[10] = (long *)0x0;
  local_170[0xd] = (long *)0x0;
  local_170[0xc] = (long *)0x0;
  local_170[0xf] = (long *)0x0;
  local_170[0xe] = (long *)0x0;
  local_170[0x11] = (long *)0x0;
  local_170[0x10] = (long *)0x0;
  local_170[0x13] = (long *)0x0;
  local_170[0x12] = (long *)0x0;
  local_170[0x15] = (long *)0x0;
  local_170[0x14] = (long *)0x0;
  local_170[0x17] = (long *)0x0;
  local_170[0x16] = (long *)0x0;
  local_170[0x19] = (long *)0x0;
  local_170[0x18] = (long *)0x0;
  local_170[0x1b] = (long *)0x0;
  local_170[0x1a] = (long *)0x0;
  local_170[0x1d] = (long *)0x0;
  local_170[0x1c] = (long *)0x0;
  local_170[0x1f] = (long *)0x0;
  local_170[0x1e] = (long *)0x0;
  local_170[0x21] = (long *)0x0;
  local_170[0x20] = (long *)0x0;
  local_170[0x23] = (long *)0x0;
  local_170[0x22] = (long *)0x0;
  local_170[0x25] = (long *)0x0;
  local_170[0x24] = (long *)0x0;
  local_170[0x27] = (long *)0x0;
  local_170[0x26] = (long *)0x0;
  plVar2 = (long *)0x0;
  if (param_1 != (long *)0x0) {
    do {
      plVar3 = (long *)param_1[1];
      param_1[1] = 0;
      if (local_170[0] == (long *)0x0) {
        pplVar4 = local_170;
      }
      else {
        uVar6 = 0;
        plVar2 = local_170[0];
        pplVar4 = local_170;
        do {
          plVar5 = &lStack_28;
          do {
            lVar8 = *plVar2;
            plVar1 = param_1;
            while (param_1 = plVar1, *param_1 < lVar8) {
              plVar5[1] = (long)param_1;
              plVar5 = param_1;
              plVar1 = (long *)param_1[1];
              if ((long *)param_1[1] == (long *)0x0) {
                param_1 = plVar2;
                goto LAB_0107fb40;
              }
            }
            if (lVar8 < *param_1) {
              plVar5[1] = (long)plVar2;
              plVar5 = plVar2;
            }
            plVar2 = (long *)plVar2[1];
          } while (plVar2 != (long *)0x0);
LAB_0107fb40:
          uVar6 = uVar6 + 1;
          plVar5[1] = (long)param_1;
          *pplVar4 = (long *)0x0;
          pplVar4 = local_170 + uVar6;
          plVar2 = *pplVar4;
          param_1 = local_20;
        } while (plVar2 != (long *)0x0);
      }
      *pplVar4 = param_1;
      plVar2 = local_170[0];
      param_1 = plVar3;
    } while (plVar3 != (long *)0x0);
  }
  lVar8 = 1;
  do {
    plVar3 = local_170[lVar8];
    if (plVar3 != (long *)0x0) {
      if (plVar2 == (long *)0x0) {
        plVar2 = plVar3;
      }
      else {
        plVar5 = &lStack_28;
        do {
          lVar7 = *plVar2;
          plVar1 = plVar3;
          while (plVar3 = plVar1, *plVar3 < lVar7) {
            plVar5[1] = (long)plVar3;
            plVar5 = plVar3;
            plVar1 = (long *)plVar3[1];
            if ((long *)plVar3[1] == (long *)0x0) {
              plVar3 = plVar2;
              goto LAB_0107fbd8;
            }
          }
          if (lVar7 < *plVar3) {
            plVar5[1] = (long)plVar2;
            plVar5 = plVar2;
          }
          plVar2 = (long *)plVar2[1];
        } while (plVar2 != (long *)0x0);
LAB_0107fbd8:
        plVar5[1] = (long)plVar3;
        plVar2 = local_20;
      }
    }
    lVar8 = lVar8 + 1;
    if (lVar8 == 0x28) {
      return;
    }
  } while( true );
}

