
/* WARNING: Removing unreachable block (ram,0x000140001bac) */
/* WARNING: Removing unreachable block (ram,0x000140001d2c) */
/* WARNING: Removing unreachable block (ram,0x000140001d24) */
/* WARNING: Removing unreachable block (ram,0x000140001d4c) */
/* WARNING: Removing unreachable block (ram,0x000140001d38) */

int __tmainCRTStartup(void)

{
  char cVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  char ***pppcVar5;
  FILE *_File;
  int *piVar6;
  char **ppcVar7;
  ulong64 uVar8;
  uchar *puVar9;
  undefined4 uVar10;
  longlong in_x18;
  void *pvVar11;
  char **ppcVar12;
  uchar *puVar13;
  longlong lVar14;
  longlong lVar15;
  char **ppcVar16;
  _startupinfo local_64;
  
  pvVar11 = *(void **)(in_x18 + 8);
LAB_140001b4c:
  if (__native_startup_lock == (void *)0x0) goto code_r0x000140001b54;
  ClearExclusiveLocal();
  while (bVar2 = false, pvVar11 != __native_startup_lock) {
    Sleep(1000);
    while (__native_startup_lock == (void *)0x0) {
      cVar1 = '\x01';
      bVar2 = (bool)ExclusiveMonitorPass(&__native_startup_lock,0x10);
      if (bVar2) {
        cVar1 = ExclusiveMonitorsStatus();
        __native_startup_lock = pvVar11;
      }
      if (cVar1 == '\0') {
        bVar2 = true;
        goto LAB_140001bbc;
      }
    }
    ClearExclusiveLocal();
  }
  goto LAB_140001bbc;
code_r0x000140001b54:
  cVar1 = '\x01';
  bVar2 = (bool)ExclusiveMonitorPass(&__native_startup_lock,0x10);
  if (bVar2) {
    cVar1 = ExclusiveMonitorsStatus();
    __native_startup_lock = pvVar11;
  }
  if (cVar1 == '\0') goto code_r0x000140001b5c;
  goto LAB_140001b4c;
code_r0x000140001b5c:
  bVar2 = true;
LAB_140001bbc:
  if (__native_startup_state == __initializing) {
                    /* WARNING: Subroutine does not return */
    _amsg_exit(0x1f);
  }
  if (__native_startup_state != __uninitialized) {
    DAT_140030148 = 1;
joined_r0x000140001eec:
    if (bVar2) {
      do {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&__native_startup_lock,0x10);
        if (bVar2) {
          __native_startup_lock = (void *)0x0;
          cVar1 = ExclusiveMonitorsStatus();
        }
      } while (cVar1 != '\0');
    }
    __dyn_tls_init((void *)0x0,2,(void *)0x0);
    ppcVar7 = envp;
    pppcVar5 = __p___initenv();
    iVar3 = argc;
    *pppcVar5 = ppcVar7;
    iVar3 = main(iVar3,argv);
    if (managedapp == 0) {
                    /* WARNING: Subroutine does not return */
      exit(iVar3);
    }
    if ((DAT_140030148 & 1) == 0) {
      _cexit();
    }
    return iVar3;
  }
  __native_startup_state = __initializing;
  _File = (FILE *)__acrt_iob_func(2);
  setvbuf(_File,(char *)0x0,4,0);
  iVar3 = _crt_atexit(safe_flush);
  if (iVar3 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  _pei386_runtime_relocator();
  _set_invalid_parameter_handler(__mingw_invalidParameterHandler);
  _fpreset();
  __mingw_initltsdrot_force = 1;
  __mingw_initltsdyn_force = 1;
  __mingw_initltssuo_force = 1;
  managedapp = 0;
  uVar10 = 1;
  if (__mingw_app_type != 0) {
    uVar10 = 2;
  }
  __set_app_type(uVar10);
  iVar3 = _fmode;
  piVar6 = (int *)__p__fmode();
  *piVar6 = iVar3;
  iVar3 = _commode;
  piVar6 = (int *)__p__commode();
  *piVar6 = iVar3;
  iVar3 = _setargv();
  if (-1 < iVar3) {
    if (_MINGW_INSTALL_DEBUG_MATHERR == 1) {
      __mingw_setusermatherr(_matherr);
    }
    if (__globallocalestatus == -1) {
      _configthreadlocale(-1);
    }
    iVar3 = _initterm_e(__xi_a,__xi_z);
    if (iVar3 != 0) {
                    /* WARNING: Subroutine does not return */
      _amsg_exit(10);
    }
    local_64.newmode = _newmode;
    iVar4 = __getmainargs(&argc,&argv,&envp,_dowildcard,&local_64);
    iVar3 = argc;
    if (-1 < iVar4) {
      lVar15 = (longlong)argc;
      ppcVar7 = malloc(lVar15 * 8 + 8);
      if (ppcVar7 != (char **)0x0) {
        if (iVar3 < 1) {
          lVar15 = 0;
        }
        else {
          ppcVar12 = ppcVar7;
          lVar14 = lVar15;
          ppcVar16 = argv;
          do {
            puVar13 = (uchar *)*ppcVar16;
            uVar8 = strlen((schar *)puVar13);
            puVar9 = malloc(uVar8 + 1);
            *ppcVar12 = (char *)puVar9;
            if (puVar9 == (uchar *)0x0) goto LAB_140001f08;
            memcpyFast(puVar9,puVar13,uVar8 + 1);
            lVar14 = lVar14 + -1;
            ppcVar12 = ppcVar12 + 1;
            ppcVar16 = ppcVar16 + 1;
          } while (lVar14 != 0);
        }
        ppcVar7[lVar15] = (char *)0x0;
        argv = ppcVar7;
        SetUnhandledExceptionFilter(cpp_unhandled_exception_filter);
        _initterm(__xc_a,__xc_z);
        __main();
        __native_startup_state = __initialized;
        goto joined_r0x000140001eec;
      }
    }
  }
LAB_140001f08:
                    /* WARNING: Subroutine does not return */
  _amsg_exit(8);
}

