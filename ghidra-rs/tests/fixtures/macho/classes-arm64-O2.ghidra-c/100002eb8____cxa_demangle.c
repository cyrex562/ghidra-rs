
void * ___cxa_demangle(long *param_1,void *param_2,ulong *param_3,undefined4 *param_4)

{
  long *plVar1;
  bool bVar2;
  bool bVar3;
  size_t sVar4;
  Node *pNVar5;
  Node *pNVar6;
  long *plVar7;
  undefined4 uVar8;
  long lVar9;
  long lVar10;
  ulong uVar11;
  long *plVar12;
  void *pvVar13;
  Node *local_13c8;
  void *local_13c0;
  ulong local_13b8;
  size_t local_13b0;
  undefined8 local_13a8;
  undefined4 local_13a0;
  undefined1 local_139c;
  long *local_1398;
  long *local_1390;
  undefined8 *local_1388;
  undefined8 *puStack_1380;
  undefined8 **local_1378;
  undefined8 local_1370;
  undefined8 uStack_1368;
  undefined8 uStack_1360;
  undefined8 uStack_1358;
  undefined8 local_1350;
  undefined8 uStack_1348;
  undefined8 local_1340;
  undefined8 uStack_1338;
  undefined8 local_1330;
  undefined8 uStack_1328;
  undefined8 local_1320;
  undefined8 uStack_1318;
  undefined8 local_1310;
  undefined8 uStack_1308;
  undefined8 local_1300;
  undefined8 uStack_12f8;
  undefined8 local_12f0;
  undefined8 uStack_12e8;
  undefined8 local_12e0;
  undefined8 uStack_12d8;
  undefined8 local_12d0;
  undefined8 uStack_12c8;
  undefined8 local_12c0;
  undefined8 uStack_12b8;
  undefined8 local_12b0;
  undefined8 uStack_12a8;
  undefined8 local_12a0;
  undefined8 uStack_1298;
  undefined8 local_1290;
  undefined8 uStack_1288;
  undefined8 uStack_1280;
  undefined8 uStack_1278;
  undefined8 *local_1270;
  undefined8 *puStack_1268;
  undefined8 **local_1260;
  undefined8 local_1258;
  undefined8 uStack_1250;
  undefined8 local_1248;
  undefined8 uStack_1240;
  undefined8 local_1238;
  undefined8 uStack_1230;
  undefined8 local_1228;
  undefined8 uStack_1220;
  undefined8 local_1218;
  undefined8 uStack_1210;
  undefined8 local_1208;
  undefined8 uStack_1200;
  undefined8 local_11f8;
  undefined8 uStack_11f0;
  undefined8 local_11e8;
  undefined8 uStack_11e0;
  undefined8 local_11d8;
  undefined8 uStack_11d0;
  undefined8 local_11c8;
  undefined8 uStack_11c0;
  undefined8 local_11b8;
  undefined8 uStack_11b0;
  undefined8 local_11a8;
  undefined8 uStack_11a0;
  undefined8 local_1198;
  undefined8 uStack_1190;
  undefined8 local_1188;
  undefined8 uStack_1180;
  undefined8 local_1178;
  undefined8 uStack_1170;
  undefined8 local_1168;
  undefined8 uStack_1160;
  undefined8 *local_1158;
  undefined8 *local_1150;
  undefined8 **local_1148;
  undefined8 local_1140;
  undefined8 uStack_1138;
  undefined8 uStack_1130;
  undefined8 uStack_1128;
  undefined8 local_1120;
  undefined8 uStack_1118;
  undefined8 uStack_1110;
  undefined8 uStack_1108;
  undefined8 *local_1100;
  undefined8 *local_10f8;
  undefined8 **local_10f0;
  undefined8 local_10e8;
  undefined8 uStack_10e0;
  undefined8 local_10d8;
  undefined8 uStack_10d0;
  undefined8 *local_10c8;
  undefined8 *local_10c0;
  undefined2 *local_10b8;
  undefined8 local_10b0;
  undefined8 uStack_10a8;
  undefined8 uStack_10a0;
  undefined8 uStack_1098;
  undefined2 local_1090;
  undefined1 local_108e;
  undefined8 local_1088;
  undefined8 local_1080;
  undefined4 local_1078;
  long local_1070;
  undefined8 uStack_1068;
  long *local_70;
  
  if ((param_1 == (long *)0x0) || ((param_2 != (void *)0x0 && (param_3 == (ulong *)0x0)))) {
    if (param_4 == (undefined4 *)0x0) {
      return (void *)0x0;
    }
    *param_4 = 0xfffffffd;
    return (void *)0x0;
  }
  sVar4 = _strlen((char *)param_1);
  local_1390 = (long *)((long)param_1 + sVar4);
  local_1378 = &local_1270;
  uStack_1288 = 0;
  local_1290 = 0;
  uStack_1278 = 0;
  uStack_1280 = 0;
  uStack_1368 = 0;
  local_1370 = 0;
  uStack_1358 = 0;
  uStack_1360 = 0;
  uStack_1348 = 0;
  local_1350 = 0;
  uStack_1338 = 0;
  local_1340 = 0;
  uStack_1328 = 0;
  local_1330 = 0;
  uStack_1318 = 0;
  local_1320 = 0;
  uStack_1308 = 0;
  local_1310 = 0;
  uStack_12f8 = 0;
  local_1300 = 0;
  uStack_12e8 = 0;
  local_12f0 = 0;
  uStack_12d8 = 0;
  local_12e0 = 0;
  uStack_12c8 = 0;
  local_12d0 = 0;
  uStack_12b8 = 0;
  local_12c0 = 0;
  uStack_12a8 = 0;
  local_12b0 = 0;
  uStack_1298 = 0;
  local_12a0 = 0;
  local_1260 = &local_1158;
  uStack_1250 = 0;
  local_1258 = 0;
  uStack_1240 = 0;
  local_1248 = 0;
  uStack_1230 = 0;
  local_1238 = 0;
  uStack_1220 = 0;
  local_1228 = 0;
  uStack_1210 = 0;
  local_1218 = 0;
  uStack_1200 = 0;
  local_1208 = 0;
  uStack_11f0 = 0;
  local_11f8 = 0;
  uStack_11e0 = 0;
  local_11e8 = 0;
  uStack_11d0 = 0;
  local_11d8 = 0;
  uStack_11c0 = 0;
  local_11c8 = 0;
  uStack_11b0 = 0;
  local_11b8 = 0;
  uStack_11a0 = 0;
  local_11a8 = 0;
  uStack_1190 = 0;
  local_1198 = 0;
  uStack_1180 = 0;
  local_1188 = 0;
  uStack_1170 = 0;
  local_1178 = 0;
  uStack_1160 = 0;
  local_1168 = 0;
  local_1148 = &local_1100;
  uStack_1138 = 0;
  local_1140 = 0;
  uStack_1128 = 0;
  uStack_1130 = 0;
  uStack_1118 = 0;
  local_1120 = 0;
  uStack_1108 = 0;
  uStack_1110 = 0;
  local_10f0 = &local_10c8;
  uStack_10e0 = 0;
  local_10e8 = 0;
  uStack_10d0 = 0;
  local_10d8 = 0;
  local_10b8 = &local_1090;
  uStack_10a8 = 0;
  local_10b0 = 0;
  uStack_1098 = 0;
  uStack_10a0 = 0;
  local_1090 = 1;
  local_108e = 0;
  local_1088 = 0xffffffffffffffff;
  local_1078 = 0;
  local_1080 = 0;
  uStack_1068 = 0;
  local_1070 = 0;
  local_1388 = &local_1370;
  puStack_1380 = &local_1370;
  local_1270 = &local_1258;
  puStack_1268 = &local_1258;
  local_1158 = &local_1140;
  local_1150 = &local_1140;
  local_1100 = &local_10e8;
  local_10f8 = &local_10e8;
  local_10c8 = &local_10b0;
  local_10c0 = &local_10b0;
  local_70 = &local_1070;
  if (sVar4 < 2) {
LAB_1000030fc:
    local_1398 = param_1;
    pNVar5 = (Node *)(anonymous_namespace)::itanium_demangle::
                     AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                     ::parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)&local_1398);
    if (local_1390 == local_1398) {
LAB_100003390:
      if (pNVar5 != (Node *)0x0) goto LAB_100003398;
    }
  }
  else {
    if ((short)*param_1 == 0x5a5f) {
      lVar10 = 2;
LAB_1000031dc:
      local_1398 = (long *)((long)param_1 + lVar10);
      pNVar6 = (Node *)(anonymous_namespace)::itanium_demangle::
                       AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                       ::parseEncoding(SUB81(&local_1398,0));
      plVar12 = local_70;
      plVar1 = local_1398;
      if (pNVar6 == (Node *)0x0) goto LAB_100003110;
      lVar10 = (long)local_1390 - (long)local_1398;
      pNVar5 = pNVar6;
      if (lVar10 != 0) {
        if ((char)*local_1398 != '.') goto LAB_100003110;
        lVar9 = local_70[1];
        if (lVar9 - 0xfc0U < 0xfffffffffffff00f || lVar9 == -0x31) {
          plVar7 = _malloc(0x1000);
          if (plVar7 == (long *)0x0) {
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          lVar9 = 0;
          *plVar7 = (long)plVar12;
          plVar7[1] = 0;
          local_70 = plVar7;
        }
        local_70[1] = lVar9 + 0x30;
        pNVar5 = (Node *)((long)local_70 + lVar9 + 0x10);
        *(undefined ***)pNVar5 = &PTR_hasRHSComponentSlow_10002e7a8;
        *(undefined1 *)((long)local_70 + lVar9 + 0x18) = 1;
        *(ushort *)((long)local_70 + lVar9 + 0x19) =
             *(ushort *)((long)local_70 + lVar9 + 0x19) & 0xf000 | 0x540;
        *(Node **)((long)local_70 + lVar9 + 0x20) = pNVar6;
        *(long **)((long)local_70 + lVar9 + 0x28) = plVar1;
        *(long *)((long)local_70 + lVar9 + 0x30) = lVar10;
        local_1398 = local_1390;
      }
LAB_100003398:
      if (param_2 == (void *)0x0) {
        local_13b0 = 0;
      }
      else {
        local_13b0 = *param_3;
      }
      local_13c8 = (Node *)&PTR__OutputBuffer_10002c288;
      local_13b8 = 0;
      local_13a8 = 0xffffffffffffffff;
      local_13a0 = 0;
      local_139c = 0;
      local_13c0 = param_2;
      (**(code **)(*(long *)pNVar5 + 0x40))(pNVar5,&local_13c8);
      if ((*(ushort *)(pNVar5 + 9) & 0xc0) != 0x40) {
        (**(code **)(local_13c8 + 0x18))(&local_13c8,pNVar5);
      }
      uVar11 = local_13b8 + 1;
      if (local_13b0 < uVar11) {
        local_13b0 = local_13b0 * 2;
        if (local_13b0 <= local_13b8 + 0x3e1) {
          local_13b0 = local_13b8 + 0x3e1;
        }
        local_13c0 = _realloc(local_13c0,local_13b0);
        if (local_13c0 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
          _abort();
        }
        uVar11 = local_13b8 + 1;
      }
      *(undefined1 *)((long)local_13c0 + local_13b8) = 0;
      if (param_3 != (ulong *)0x0) {
        *param_3 = uVar11;
      }
      uVar8 = 0;
      local_13b8 = uVar11;
      pvVar13 = local_13c0;
      goto joined_r0x000100003460;
    }
    if (sVar4 == 2) goto LAB_1000030fc;
    if ((short)*param_1 == 0x5f5f && *(char *)((long)param_1 + 2) == 'Z') {
      lVar10 = 3;
      goto LAB_1000031dc;
    }
    if (sVar4 < 4) goto LAB_1000030fc;
    if ((int)*param_1 == 0x5a5f5f5f) {
      lVar10 = 4;
    }
    else {
      if ((sVar4 == 4) || ((int)*param_1 != 0x5f5f5f5f || *(char *)((long)param_1 + 4) != 'Z'))
      goto LAB_1000030fc;
      lVar10 = 5;
    }
    local_1398 = (long *)((long)param_1 + lVar10);
    local_13c8 = (Node *)(anonymous_namespace)::itanium_demangle::
                         AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                         ::parseEncoding(SUB81(&local_1398,0));
    if (((local_13c8 != (Node *)0x0) && (0xc < (ulong)((long)local_1390 - (long)local_1398))) &&
       (*local_1398 == 0x695f6b636f6c625f && *(long *)((long)local_1398 + 5) == 0x656b6f766e695f6b))
    {
      plVar1 = (long *)((long)local_1398 + 0xd);
      if ((plVar1 == local_1390) || (*(char *)plVar1 != '_')) {
        bVar2 = false;
        local_1398 = plVar1;
      }
      else {
        bVar2 = true;
        local_1398 = (long *)((long)local_1398 + 0xe);
      }
      plVar1 = local_1398;
      bVar3 = bVar2;
      if (((local_1390 != local_1398) && (-1 < (long)(char)*local_1398)) &&
         ((*(uint *)(PTR___DefaultRuneLocale_100028098 + (long)(char)*local_1398 * 4 + 0x3c) >> 10 &
          1) != 0)) {
        do {
          if (((long)(char)*local_1398 < 0) ||
             ((*(uint *)(PTR___DefaultRuneLocale_100028098 + (long)(char)*local_1398 * 4 + 0x3c) >>
               10 & 1) == 0)) {
            plVar12 = local_1398;
            goto LAB_10000349c;
          }
          local_1398 = (long *)((long)local_1398 + 1);
        } while (local_1398 != local_1390);
        plVar12 = local_1390;
LAB_10000349c:
        bVar3 = false;
        if (plVar12 == plVar1) {
          bVar3 = bVar2;
        }
      }
      if (!bVar3) {
        if (local_1390 != local_1398) {
          if ((char)*local_1398 != '.') goto LAB_100003110;
          local_1398 = local_1390;
        }
        pNVar5 = (anonymous_namespace)::itanium_demangle::
                 AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                 ::
                 make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[34],(anonymous_namespace)::itanium_demangle::Node*&>
                           ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                             *)&local_1398,"invocation function for block in ",&local_13c8);
        goto LAB_100003390;
      }
    }
  }
LAB_100003110:
  pvVar13 = (void *)0x0;
  uVar8 = 0xfffffffe;
joined_r0x000100003460:
  plVar1 = local_70;
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = uVar8;
  }
  while (local_70 = plVar1, local_70 != (long *)0x0) {
    while( true ) {
      plVar1 = (long *)*local_70;
      if (local_70 == &local_1070) break;
      plVar1 = local_70;
      local_70 = (long *)*local_70;
      _free(plVar1);
      if (local_70 == (long *)0x0) goto LAB_100003150;
    }
  }
LAB_100003150:
  local_1070 = 0;
  uStack_1068 = 0;
  local_70 = &local_1070;
  if (local_10c8 != &local_10b0) {
    _free(local_10c8);
  }
  if (local_1100 != &local_10e8) {
    _free(local_1100);
  }
  if (local_1158 != &local_1140) {
    _free(local_1158);
  }
  if (local_1270 != &local_1258) {
    _free(local_1270);
  }
  if (local_1388 != &local_1370) {
    _free(local_1388);
  }
  return pvVar13;
}

