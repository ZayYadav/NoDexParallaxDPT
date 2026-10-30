package com.parallax.parallax.builder;


import com.alibaba.fastjson2.JSON;
import com.iyxan23.zipalignjava.ZipAlign;
import com.parallax.parallax.Parallax;
import com.parallax.parallax.config.Const;
import com.parallax.parallax.config.ProtectRules;
import com.parallax.parallax.config.ShellConfig;
import com.parallax.parallax.dex.HighValueVmCoordinator;
import com.parallax.parallax.dex.JunkCodeGenerator;
import com.parallax.parallax.elf.ReadElf;
import com.parallax.parallax.hardening.MandatoryMethods;
import com.parallax.parallax.hardening.OneWaySeal;
import com.parallax.parallax.hardening.ProtectionReport;
import com.parallax.parallax.model.Instruction;
import com.parallax.parallax.model.MultiDexCode;
import com.parallax.parallax.task.ThreadPool;
import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.DexUtils;
import com.parallax.parallax.util.FileUtils;
import com.parallax.parallax.util.HexUtils;
import com.parallax.parallax.util.IoUtils;
import com.parallax.parallax.util.KeyUtils;
import com.parallax.parallax.util.LogUtils;
import com.parallax.parallax.util.MultiDexCodeUtils;
import com.parallax.parallax.util.StringUtils;
import com.parallax.parallax.util.ZipUtils;

import net.lingala.zip4j.model.enums.CompressionMethod;

import org.apache.commons.lang3.tuple.Pair;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

public abstract class AndroidPackage {

    public static abstract class Builder {
        public String filePath = null;
        public String outputPath = null;
        public String packageName = null;
        public boolean debuggable = false;
        public boolean sign = true;
        public boolean appComponentFactory = true;
        public boolean dumpCode = false;
        public List<String> excludedAbi;
        public String rulesFilePath;
        public boolean keepClasses = false;
        public boolean smaller = false;
        public String protectConfigFile = null;
        public boolean verifySign = false;
        public boolean oneWaySeal = false;
        public boolean autoCriticalStrict = false;
        public boolean requireZeroBytecode = false;
        public int riskCheckFlags = 0;

        public Builder filePath(String path) {
            this.filePath = path;
            return this;
        }

        public Builder outputPath(String outputPath) {
            this.outputPath = outputPath;
            return this;
        }

        public Builder excludedAbi(List<String> excludedAbi) {
            this.excludedAbi = excludedAbi;
            return this;
        }

        public Builder packageName(String packageName) {
            this.packageName = packageName;
            return this;
        }

        public Builder smaller(boolean smaller) {
            this.smaller = smaller;
            return this;
        }

        public Builder protectConfigFile(String protectConfigFile) {
            this.protectConfigFile = protectConfigFile;
            return this;
        }

        public Builder verifySign(boolean verifySign) {
            this.verifySign = verifySign;
            return this;
        }

        public Builder oneWaySeal(boolean oneWaySeal) {
            this.oneWaySeal = oneWaySeal;
            return this;
        }

        public Builder autoCriticalStrict(boolean autoCriticalStrict) {
            this.autoCriticalStrict = autoCriticalStrict;
            return this;
        }

        public Builder requireZeroBytecode(boolean requireZeroBytecode) {
            this.requireZeroBytecode = requireZeroBytecode;
            return this;
        }

        public Builder riskCheckFlags(int riskCheckFlags) {
            this.riskCheckFlags = riskCheckFlags;
            return this;
        }

        public Builder debuggable(boolean debuggable) {
            this.debuggable = debuggable;
            return this;
        }

        public Builder sign(boolean sign) {
            this.sign = sign;
            return this;
        }

        public Builder dumpCode(boolean dumpCode) {
            this.dumpCode = dumpCode;
            return this;
        }

        public Builder appComponentFactory(boolean appComponentFactory) {
            this.appComponentFactory = appComponentFactory;
            return this;
        }

        public Builder rulesFile(String rulesFilePath) {
            this.rulesFilePath = rulesFilePath;
            return this;
        }

        public Builder keepClasses(boolean keepClasses) {
            this.keepClasses = keepClasses;
            return this;
        }

        public abstract AndroidPackage build();
    } // Builder

    private String filePath = null;
    private String packageName = null;
    private boolean debuggable = false;
    private boolean sign = true;
    private boolean appComponentFactory = true;
    private boolean dumpCode = false;
    private boolean smaller = false;
    private List<String> excludedAbi;
    private String outputPath = null;
    private String rulesFilePath = null;
    private boolean keepClasses = false;
    private String protectConfigFile;
    private boolean verifySign = false;
    private boolean oneWaySeal = false;
    private boolean autoCriticalStrict = false;
    private boolean requireZeroBytecode = false;
    private int riskCheckFlags = 0;
    private volatile String lastBuiltPackagePath = null;
    protected OneWaySeal.Session oneWaySession = null;

    public AndroidPackage(Builder builder) {
        setFilePath(builder.filePath);
        setDebuggable(builder.debuggable);
        setAppComponentFactory(builder.appComponentFactory);
        setSign(builder.sign);
        setPackageName(builder.packageName);
        setDumpCode(builder.dumpCode);
        setExcludedAbi(builder.excludedAbi);
        setOutputPath(builder.outputPath);
        setRulesFilePath(builder.rulesFilePath);
        setKeepClasses(builder.keepClasses);
        setSmaller(builder.smaller);
        setProtectConfigFile(builder.protectConfigFile);
        setVerifySign(builder.verifySign);
        setOneWaySeal(builder.oneWaySeal);
        setAutoCriticalStrict(builder.autoCriticalStrict);
        setRequireZeroBytecode(builder.requireZeroBytecode);
        setRiskCheckFlags(builder.riskCheckFlags);
    }

    public void setOneWaySeal(boolean oneWaySeal) {
        this.oneWaySeal = oneWaySeal;
    }

    public boolean isOneWaySeal() {
        return oneWaySeal;
    }

    public void setAutoCriticalStrict(boolean autoCriticalStrict) {
        this.autoCriticalStrict = autoCriticalStrict;
    }

    public boolean isAutoCriticalStrict() {
        return autoCriticalStrict;
    }

    public void setRequireZeroBytecode(boolean requireZeroBytecode) {
        this.requireZeroBytecode = requireZeroBytecode;
    }

    public boolean isRequireZeroBytecode() {
        return requireZeroBytecode;
    }

    public String getLastBuiltPackagePath() {
        return lastBuiltPackagePath;
    }

    public void setProtectConfigFile(String protectConfigFile) {
        this.protectConfigFile = protectConfigFile;
    }

    public String getProtectConfigFile() {
        return protectConfigFile;
    }

    public void setVerifySign(boolean verifySign) {
        this.verifySign = verifySign;
    }

    public boolean isVerifySign() {
        return verifySign;
    }

    public int getRiskCheckFlags() {
        return riskCheckFlags;
    }

    public void setRiskCheckFlags(int riskCheckFlags) {
        this.riskCheckFlags = riskCheckFlags;
    }

    public boolean isSmaller() {
        return smaller;
    }

    public void setSmaller(boolean smaller) {
        this.smaller = smaller;
    }

    private void setKeepClasses(boolean keepClasses) {
        this.keepClasses = keepClasses;
    }

    public boolean isKeepClasses() {
        return keepClasses;
    }

    private void setRulesFilePath(String rulesFilePath) {
        this.rulesFilePath = rulesFilePath;
    }

    public String getRulesFilePath() {
        return rulesFilePath;
    }

    public String getOutputPath() {
        return outputPath;
    }

    public void setOutputPath(String outputPath) {
        this.outputPath = outputPath;
    }

    public void setExcludedAbi(List<String> excludedAbi) {
        this.excludedAbi = excludedAbi;
    }

    public String getFilePath() {
        return filePath;
    }

    public void setFilePath(String filePath) {
        this.filePath = filePath;
    }

    public boolean isDebuggable() {
        return debuggable;
    }

    public void setDebuggable(boolean debuggable) {
        this.debuggable = debuggable;
    }

    public boolean isSign() {
        return sign;
    }

    public void setSign(boolean sign) {
        this.sign = sign;
    }

    public boolean isAppComponentFactory() {
        return appComponentFactory;
    }

    public void setAppComponentFactory(boolean appComponentFactory) {
        this.appComponentFactory = appComponentFactory;
    }

    public String getPackageName() {
        return packageName;
    }

    public void setPackageName(String packageName) {
        this.packageName = packageName;
    }

    public void setDumpCode(boolean dumpCode) {
        this.dumpCode = dumpCode;
    }

    public boolean isDumpCode() {
        return dumpCode;
    }

    /**
     * Combine the compressed dex file with the shell dex to create a new dex file.
     */
    protected void combineDexZipWithShellDex(String packageMainProcessPath) {
        try {
            File shellDexFile = new File(getProxyDexPath());
            File renameDexFile = new File(getRenameDexPath());

            ShellConfig shellConfig = ShellConfig.getInstance();

            boolean needRename = !org.apache.commons.lang3.StringUtils.isBlank(shellConfig.getShellPackageName())
                    && !Const.DEFAULT_SHELL_PACKAGE_NAME.equals(shellConfig.getShellPackageName());

            if(needRename) {
                DexUtils.renamePackageName(shellDexFile, renameDexFile, shellConfig.getSlashShellPackageName());
            }

            File originalDexZipFile = new File(getOutAssetsDir(packageMainProcessPath).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_NAME);
            byte[] zipData = com.android.dex.util.FileUtils.readFile(originalDexZipFile);// Read the zip file as binary data
            byte[] unShellDexArray =  com.android.dex.util.FileUtils.readFile(!needRename ? shellDexFile : renameDexFile); // Read the dex file as binary data
            int zipDataLen = zipData.length;
            int unShellDexLen = unShellDexArray.length;
            LogUtils.info("Dexes zip file size: %s", zipDataLen);
            LogUtils.info("Proxy dex file size: %s", unShellDexLen);
            int totalLen = zipDataLen + unShellDexLen + 4;// An additional 4 bytes are added to store the length
            byte[] newDexBytes = new byte[totalLen]; // Allocate the new length

            // Add the shell code
            System.arraycopy(unShellDexArray, 0, newDexBytes, 0, unShellDexLen);// First, copy the dex content
            // Add the unencrypted zip data
            System.arraycopy(zipData, 0, newDexBytes, unShellDexLen, zipDataLen); // Then copy the APK content after the dex content
            // Add the length of the shell data
            System.arraycopy(FileUtils.intToByte(zipDataLen), 0, newDexBytes, totalLen - 4, 4);// The last 4 bytes are for the length

            // Modify the DEX file size header
            FileUtils.fixFileSizeHeader(newDexBytes);
            // Modify the DEX SHA1 header
            FileUtils.fixSHA1Header(newDexBytes);
            // Modify the DEX CheckSum header
            FileUtils.fixCheckSumHeader(newDexBytes);

            String targetDexFile = getDexDir(packageMainProcessPath) + File.separator + "classes.dex";


            File file = new File(targetDexFile);
            if (!file.exists()) {
                file.createNewFile();
            }

            // Output the new dex file
            try (FileOutputStream localFileOutputStream = new FileOutputStream(targetDexFile)) {
                localFileOutputStream.write(newDexBytes);
                localFileOutputStream.flush();
            }
            LogUtils.info("New Dex file generated: " + targetDexFile);
            // Delete the dex zip package
            FileUtils.deleteRecurse(originalDexZipFile);
            FileUtils.deleteRecurse(renameDexFile);
        }catch (Exception e){
            e.printStackTrace();
        }

    }

    private String getUnsignPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"unsign");
    }

    private String getUnzipalignPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"unzipalign");
    }

    private String getSignedPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"signed");
    }

    public void writeConfig(String packageDir, byte[] key) {
        String packageName = getPackageName();
        if (packageName == null || packageName.isEmpty()) {
            throw new IllegalStateException("package name is empty, cannot derive config aes key");
        }
        String buildKey = Parallax.getBuildKey();
        if (buildKey == null || buildKey.isEmpty()) {
            throw new IllegalStateException("parallax build key is missing, cannot derive config aes key");
        }
        File configFile = new File(getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_SHELL_CONFIG_STORE_NAME);
        ShellConfig shellConfig = ShellConfig.getInstance();
        String json = shellConfig.toJson();
        String keyMaterial = packageName + "_" + buildKey;
        LogUtils.info("Write config: " + json);
        byte[] masterKey = CryptoUtils.hmacSha256(key, keyMaterial);
        byte[] iv = KeyUtils.generateIV(key);
        byte[] secData = CryptoUtils.encryptAuthenticatedConfig(masterKey, iv, json.getBytes(StandardCharsets.UTF_8));
        IoUtils.writeFile(configFile.getAbsolutePath(), secData);
    }

    /**
     * Write proxy ApplicationName
     */
    public abstract void writeProxyAppName(String manifestDir);

    public abstract void writeProxyComponentFactoryName(String manifestDir);

    public abstract void setExtractNativeLibs(String manifestDir);

    public abstract void setDebuggable(String manifestDir,boolean debuggable);

    public File getWorkspaceDir() {
        return FileUtils.getDir(Const.ROOT_OF_OUT_DIR, "parallaxOut-" + Const.RANDOM_DIR_NAME);
    }

    /**
     * Get last process（zipalign，sign）dir
     */
    public File getLastProcessDir() {
        return FileUtils.getDir(Const.ROOT_OF_OUT_DIR, "parallaxLastProcess-" + Const.RANDOM_DIR_NAME);
    }

    protected abstract File getOutAssetsDir(String packageDir);

    public abstract String getLibDir(String packageDir);

    public abstract String getDexDir(String packageDir);

    public File getKeepDexTempDir(String packageDir) {
        return FileUtils.getDir(getDexDir(packageDir), "keep-dex-dir");
    }

    public String getProxyApplicationName() {
        return String.format(Locale.US, "%s.%s", ShellConfig.getInstance().getShellPackageName(), "ProxyApplication");
    }

    public String getProxyComponentFactory() {
        return String.format(Locale.US, "%s.%s", ShellConfig.getInstance().getShellPackageName(), "ProxyComponentFactory");
    }

    protected String getProxyDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "classes.dex";
    }

    protected String getRenameDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "rename_classes.dex";
    }

    private void addProxyDex(String packageOutDir) {
        addDex(getProxyDexPath(), packageOutDir);
    }

    protected String getJunkCodeDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "junkcode.dex";
    }

    protected void addJunkCodeDex(String packageDir) {
        addDex(getJunkCodeDexPath(), getDexDir(packageDir));
    }

    protected void addKeepDexes(String packageDir) {
        File keepDexTempDir = getKeepDexTempDir(packageDir);
        File[] files = keepDexTempDir.listFiles();

        if(files != null) {
            for (File file : files) {
                if(file.getName().endsWith(".dex")) {
                    addDex(file.getAbsolutePath(), getDexDir(packageDir));
                }
            }
        }
    }

    public void compressDexFiles(String packageDir) {
        Map<String, CompressionMethod> rulesMap = new HashMap<>();
        rulesMap.put("classes\\d*.dex", CompressionMethod.STORE);
        String unalignedFilePath = getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_UNALIGNED_NAME;
        String alignedFilePath = getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_NAME;
        ZipUtils.compress(getDexFiles(getDexDir(packageDir))
                , unalignedFilePath
                , rulesMap
        );
        RandomAccessFile randomAccessFile = null;
        FileOutputStream out = null;
        boolean isAligned = false;
        try {
            randomAccessFile = new RandomAccessFile(unalignedFilePath, "r");
            out = new FileOutputStream(alignedFilePath);
            ZipAlign.alignZip(randomAccessFile, out);
            IoUtils.close(randomAccessFile);
            IoUtils.close(out);
            org.apache.commons.io.FileUtils.forceDelete(new File(unalignedFilePath));
            LogUtils.info("zip aligned: " + alignedFilePath);
            isAligned = true;
        }
        catch (Exception e) {
            LogUtils.warn("WARNING: ZipAlign failed: %s", unalignedFilePath);
        }
        finally {
            IoUtils.close(randomAccessFile);
            IoUtils.close(out);
        }

        if(!isAligned) {
            try {
                Files.move(Paths.get(unalignedFilePath), Paths.get(alignedFilePath), StandardCopyOption.REPLACE_EXISTING);
            }
            catch (Exception e1) {
                e1.printStackTrace();
            }
        }
    }

    public void copyNativeLibs(String packageDir) {
        File sourceDirRoot = new File(FileUtils.getExecutablePath(), "shell-files" + File.separator + "libs");
        File destDirRoot = new File(getOutAssetsDir(packageDir).getAbsolutePath(), Const.KEY_LIBS_DIR_NAME);

        if (!destDirRoot.exists()) {
            destDirRoot.mkdirs();
        }

        File[] abiDirs = sourceDirRoot.listFiles();
        if (abiDirs == null) {
            return;
        }

        for (File abiDir : abiDirs) {
            if (!abiDir.isDirectory()) {
                continue;
            }

            String abiName = abiDir.getName();

            if (excludedAbi != null && excludedAbi.contains(abiName)) {
                LogUtils.info("Skipping excluded ABI: " + abiName);
                continue;
            }

            File destAbiDir = new File(destDirRoot, abiName);
            if (!destAbiDir.exists()) {
                destAbiDir.mkdirs();
            }

            File[] libFiles = abiDir.listFiles();
            if (libFiles == null) {
                continue;
            }

            for (File libFile : libFiles) {
                if (libFile.isFile() && libFile.getName().endsWith(".so")) {
                    File destFile = new File(destAbiDir, libFile.getName());
                    try {
                        Files.copy(libFile.toPath(), destFile.toPath(),
                                StandardCopyOption.REPLACE_EXISTING);
                    } catch (IOException e) {
                        LogUtils.error("Failed to copy library: " + e.getMessage());
                    }
                }
            }
        }
    }

    public void encryptSoFiles(String packageOutDir, byte[] rc4Key){
        File obfDir = new File(getOutAssetsDir(packageOutDir).getAbsolutePath() + File.separator, Const.KEY_LIBS_DIR_NAME);
        File[] soAbiDirs = obfDir.listFiles();
        if(soAbiDirs == null) {
            return;
        }

        for (File soAbiDir : soAbiDirs) {
            File[] soFiles = soAbiDir.listFiles();
            if(soFiles == null) {
                continue;
            }

            for (File soFile : soFiles) {
                if(!soFile.getAbsolutePath().endsWith(".so")) {
                    continue;
                }
                encryptSoFile(soFile, rc4Key);
                writeSoFileCryptKey(soFile, rc4Key);
            }
        }

    }

    private void encryptSoFile(File soFile, byte[] rc4Key) {
        try (ReadElf readElf = new ReadElf(soFile)) {
            List<ReadElf.SectionHeader> sectionHeaders = readElf.getSectionHeaders();
            for (ReadElf.SectionHeader sectionHeader : sectionHeaders) {
                if(".bitcode".equals(sectionHeader.getName())) {
                    LogUtils.info("start encrypt %s section: %s, offset: %s, size: %s",
                            soFile.getAbsolutePath(),
                            sectionHeader.getName(),
                            HexUtils.toHexString(sectionHeader.getOffset()),
                            sectionHeader.getSize()
                    );

                    byte[] bitcode = IoUtils.readFile(soFile.getAbsolutePath(),
                            sectionHeader.getOffset(),
                            (int)sectionHeader.getSize()
                    );

                    byte[] enc = CryptoUtils.rc4Crypt(rc4Key, bitcode);
                    IoUtils.writeFile(soFile.getAbsolutePath(),enc,sectionHeader.getOffset());
                }
            }
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void writeSoFileCryptKey(File soFile, byte[] rc4key) {
        try (ReadElf readElf = new ReadElf(soFile)) {
            ReadElf.Symbol symbol = readElf.getDynamicSymbol(Const.RC4_KEY_SYMBOL);
            if(symbol == null) {
                LogUtils.warn("cannot find symbol in %s, no need write key", soFile.getName());
                return;
            }
            else {
                LogUtils.info("find symbol(%s) in %s", HexUtils.toHexString(symbol.value), soFile.getName());
            }
            long value = symbol.value;
            int shndx = symbol.shndx;
            List<ReadElf.SectionHeader> sectionHeaders = readElf.getSectionHeaders();
            ReadElf.SectionHeader sectionHeader = sectionHeaders.get(shndx);
            long symbolDataOffset = sectionHeader.getOffset() + value - sectionHeader.getAddr();
            LogUtils.info("write symbol data to %s(%s)", soFile.getName(), HexUtils.toHexString(symbolDataOffset));

            IoUtils.writeFile(soFile.getAbsolutePath(),rc4key,symbolDataOffset);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void deleteAllDexFiles(String packageDir){
        List<File> dexFiles = getDexFiles(getDexDir(packageDir));
        for (File dexFile : dexFiles) {
            dexFile.delete();
        }
    }

    private void addDex(String dexFilePath, String dexFilesSavePath){
        File dexFile = new File(dexFilePath);
        List<File> dexFiles = getDexFiles(dexFilesSavePath);
        int newDexNameNumber = dexFiles.size() + 1;
        String newDexPath = dexFilesSavePath + File.separator + "classes.dex";
        if(newDexNameNumber > 1) {
            newDexPath = dexFilesSavePath + File.separator + String.format(Locale.US, "classes%d.dex", newDexNameNumber);
        }
        byte[] dexData = IoUtils.readFile(dexFile.getAbsolutePath());
        IoUtils.writeFile(newDexPath,dexData);
    }

    protected abstract String getManifestFilePath(String packageOutDir);

    public abstract void saveApplicationName(String packageOutDir);

    public abstract void saveAppComponentFactory(String packageOutDir);

    private boolean isSystemComponentFactory(String name){
        if(name.equals("androidx.core.app.CoreComponentFactory") || name.equals("android.support.v4.app.CoreComponentFactory")){
            return true;
        }
        return false;
    }

    public boolean isAndroidPackageFile(File f) {
        return f.getAbsolutePath().endsWith(".apk")
                || f.getAbsolutePath().endsWith(".aab");
    }

    public void extractDexCode(String packageDir, String dexCodeSavePath) {
        List<File> dexFiles = getDexFiles(getDexDir(packageDir));
        Map<Integer,List<Instruction>> instructionMap = new HashMap<>();
        String appNameNew = Const.KEY_CODE_ITEM_STORE_NAME;
        String dataOutputPath = dexCodeSavePath + File.separator + appNameNew;

        CountDownLatch countDownLatch = new CountDownLatch(dexFiles.size());
        AtomicInteger totalClassesCount = new AtomicInteger(0);
        AtomicInteger keepClassesCount = new AtomicInteger(0);

        ShellConfig shellConfig = ShellConfig.getInstance();
        if (shellConfig.getInsnsXorKey() == 0) {
            int key = new SecureRandom().nextInt();
            if (key == 0) {
                key = 0x6f3a2c1d;
            }
            shellConfig.setInsnsXorKey(key);
        }
        for(File dexFile : dexFiles) {
            ThreadPool.getInstance().execute(() -> {
                final int dexNo = DexUtils.getDexNumber(dexFile.getName());
                if(dexNo < 0) {
                    countDownLatch.countDown();
                    return;
                }

                File injectedDexFile = new File(dexFile.getAbsolutePath() + "_inject.dex");

                try {
                    DexUtils.injectInvokeMethod(dexFile.getAbsolutePath(),
                            injectedDexFile.getAbsolutePath(),
                            shellConfig.getJniClassNameSig()
                    );

                    dexFile.delete();

                    injectedDexFile.renameTo(dexFile);
                }
                catch (Exception e) {
                    injectedDexFile.delete();
                }

                if(isKeepClasses() && DexUtils.dexContainsKeepInPlace(dexFile)) {
                    // Skip split entirely for dexes containing keep-in-place classes (e.g. Compose):
                    // the re-partition would break Compose's cross-dex interface linking and cause IncompatibleClassChangeError.
                    // The dex still goes through extractAllMethods (rule-matched classes are skipped as usual); it is just not split.
                    LogUtils.info("Skip split for dex with keep-in-place classes (e.g. Compose): %s", dexFile.getName());
                }
                else if(isKeepClasses()) {
                    File keepDex = new File(getKeepDexTempDir(packageDir).getAbsolutePath() + File.separator + dexFile.getName());
                    File splitDex = new File(dexFile.getAbsolutePath() + "_split.dex");

                    try {
                        Pair<Integer, Integer> classesCountPair = DexUtils.splitDex(dexFile, keepDex, splitDex);

                        keepClassesCount.set(keepClassesCount.get() + classesCountPair.getKey());
                        totalClassesCount.set(totalClassesCount.get() + classesCountPair.getValue());

                        dexFile.delete();

                        splitDex.renameTo(dexFile);
                    } catch (Exception e) {
                        LogUtils.warn("WARNING: split %s fail", dexFile.getName());
                        keepDex.delete();
                        splitDex.delete();
                    }
                }

                String extractedDexName = dexFile.getName().endsWith(".dex") ? dexFile.getName().replaceAll("\\.dex$", "_extracted.dat") : "_extracted.dat";
                File extractedDexFile = new File(dexFile.getParent(), extractedDexName);

                boolean obfuscate = !isSmaller();
                DexUtils.MethodStats stats = new DexUtils.MethodStats(true, isRequireZeroBytecode());
                List<Instruction> ret = DexUtils.extractAllMethods(dexFile, extractedDexFile, getPackageName(), isDumpCode(), obfuscate, stats);
                instructionMap.put(dexNo, ret);
                ProtectionReport.getInstance().addDptStats(stats.totalMethods,
                        stats.protectedMethods, stats.excludedMethods,
                        stats.deferredMethods, stats.duplicateCodeMethods);
                ProtectionReport.getInstance().recordDptSignatures(stats.protectedSignatures);
                ProtectionReport.getInstance().recordResidualCode(stats.residualSignatures);

                File dexFileRightHashes = new File(dexFile.getParent(), FileUtils.getNewFileSuffix(dexFile.getName(),"dat"));

                try {
                    DexUtils.writeHashes(extractedDexFile, dexFileRightHashes);
                    dexFile.delete();
                    dexFileRightHashes.renameTo(dexFile);
                }
                catch (Exception e) {
                }
                finally {
                    if(extractedDexFile.exists()) {
                        extractedDexFile.delete();
                    }
                }

                if("classes.dex".equals(dexFile.getName())) {
                    String dexSignature = DexUtils.getDexSignature(dexFile);
                    ShellConfig.getInstance().setDexSign(dexSignature);
                }
                countDownLatch.countDown();
            });

        }

        ThreadPool.getInstance().shutdown();

        try {
            countDownLatch.await();
        }
        catch (Exception ignored){
        }

        if(isKeepClasses()) {
            LogUtils.info("Keep classes: %d, total classes: %d", keepClassesCount.get(), totalClassesCount.get());
        }
        MultiDexCode multiDexCode = MultiDexCodeUtils.makeMultiDexCode(instructionMap);

        MultiDexCodeUtils.writeMultiDexCode(dataOutputPath,multiDexCode);

    }
    /**
     * Get all dex files
     */
    public List<File> getDexFiles(String dir) {
        List<File> dexFiles = new ArrayList<>();
        File dirFile = new File(dir);
        File[] files = dirFile.listFiles();
        if(files != null) {
            Arrays.stream(files).filter(it -> it.getName().endsWith(".dex")).forEach(dexFiles::add);
        }
        return dexFiles;
    }

    protected void buildPackage(String originPackagePath, String unpackFilePath, String savePath) {
        String outputPath = getOutputPath();
        File outputPathFile;
        String outputDir;
        String resultFileName = null;
        ShellConfig shellConfig = ShellConfig.getInstance();

        if (outputPath != null) {
            outputPathFile = new File(outputPath);
            if (isAndroidPackageFile(outputPathFile)) {
                outputPathFile = new File(outputPath.contains(File.separator) ? outputPath : "." + File.separator + outputPath);

                outputDir = outputPathFile.getParent();
                resultFileName = outputPathFile.getName();
            } else {
                outputDir = outputPath;
            }
        } else {
            outputDir = savePath;
        }

        File outputDirFile = new File(outputDir);
        if (!outputDirFile.exists()) {
            outputDirFile.mkdirs();
        }

        String originPackageName = new File(originPackagePath).getName();
        String packageLastProcessDir = getLastProcessDir().getAbsolutePath();

        String unzipalignPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? "temp_" + resultFileName : getUnzipalignPackageName(originPackageName));

        if(isSmaller()) {
            LogUtils.info("Used smaller option");
        }
        ZipUtils.zip(unpackFilePath, unzipalignPackagePath, isSmaller());

        String keyStoreFilePath = packageLastProcessDir + File.separator + Const.KEY_STORE_ASSET_NAME;

        try {
            ZipUtils.readResourceFromRuntime(Const.KEY_STORE_ASSET_PATH, keyStoreFilePath);
        }
        catch (IOException e){
            e.printStackTrace();
        }

        String unsignedPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? "unsigned_" + resultFileName : getUnsignPackageName(originPackageName));

        boolean zipalignSuccess = false;

        try {
            zipalign(unzipalignPackagePath, unsignedPackagePath);
            zipalignSuccess = true;
            LogUtils.info("zipalign success.");
        } catch (Exception e) {
            LogUtils.error("zipalign failed!");
        }

        String willSignPackagePath = zipalignSuccess ? unsignedPackagePath : unzipalignPackagePath;

        boolean signResult = false;

        String signedPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? resultFileName : getSignedPackageName(originPackageName));

        File signedPackageFile = new File(signedPackagePath);
        if(isSign()) {
            final boolean useDefaultKeyStore = shellConfig.getSignatureConfig() == null
                    || !new File(shellConfig.getSignatureConfig().getKeystore()).exists();
            for (int attempt = 1; attempt <= 4 && !signResult; attempt++) {
                if (attempt > 1) {
                    LogUtils.warn("Signing failed once; retrying with the same input");
                    if (signedPackageFile.exists() && !signedPackageFile.delete()) {
                        LogUtils.warn("Cannot remove partial signed output: %s", signedPackagePath);
                    }
                }
                if (useDefaultKeyStore) {
                    LogUtils.info("Use default key store");
                    signResult = signPackageDebug(willSignPackagePath, keyStoreFilePath, signedPackagePath);
                } else {
                    LogUtils.info("Use custom key store");
                    signResult = sign(willSignPackagePath,
                            shellConfig.getSignatureConfig().getKeystore(),
                            signedPackagePath,
                            shellConfig.getSignatureConfig().getAlias(),
                            shellConfig.getSignatureConfig().getStorePassword(),
                            shellConfig.getSignatureConfig().getKeyPassword()
                            );
                }
                if (signResult && signedPackageFile.length() <= 0) {
                    LogUtils.warn("Signer produced an empty output");
                    signResult = false;
                }
            }
        }
        else {
            try {
                if(outputPath != null) {
                    Files.copy(Paths.get(willSignPackagePath), Paths.get(signedPackagePath),
                            StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException ignored) {}
        }

        File willSignPackageFile = new File(willSignPackagePath);
        File keyStoreFile = new File(keyStoreFilePath);
        File idsigFile = new File(signedPackagePath + ".idsig");

        LogUtils.info("unsign package file: %s, exists: %s", willSignPackageFile.getAbsolutePath(), willSignPackageFile.exists());

        if (isOneWaySeal() && isSign() && !signResult) {
            throw new IllegalStateException("One-way seal requires a signed output, but signing failed.");
        }

        String resultPath = signedPackageFile.exists() ? signedPackageFile.getAbsolutePath() : willSignPackageFile.getAbsolutePath();
        lastBuiltPackagePath = resultPath;

        String pinnedSha256 = shellConfig.getAppSignSha256();
        ProtectionReport.getInstance().recordSigning(
                signResult,
                pinnedSha256 != null,
                pinnedSha256,
                signResult
                        ? "signed during protection; the output may be re-signed with any keystore"
                        : (isSign()
                        ? "signing was requested but failed"
                        : "output left unsigned so it can be signed externally"));

        if (signResult && willSignPackageFile.exists()) {
            deleteIntermediate(willSignPackageFile);
        }

        if(signResult) {
            LogUtils.info("signed package file: " + signedPackageFile.getAbsolutePath());
        }

        if(zipalignSuccess) {
            try {
                File unzipalignFile = new File(unzipalignPackagePath);
                if (unzipalignFile.exists()) {
                    deleteIntermediate(unzipalignFile);
                }
            }catch (Exception e){
                LogUtils.debug("unzipalign package path err = %s", e);
            }
        }

        if (idsigFile.exists()) {
            deleteIntermediate(idsigFile);
        }

        if (keyStoreFile.exists()) {
            deleteIntermediate(keyStoreFile);
        }
        LogUtils.info("protected package output path: " + resultPath + "\n");
    }

    protected void cleanupWorkspace(File dir) {
        if (dir == null || !dir.exists()) {
            return;
        }
        if (isOneWaySeal()) {
            OneWaySeal.secureDelete(dir);
        } else {
            FileUtils.deleteRecurse(dir);
        }
    }

    private void deleteIntermediate(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        if (isOneWaySeal()) {
            OneWaySeal.secureDelete(file);
        } else {
            file.delete();
        }
    }

    private boolean signPackageDebug(String packagePath, String keyStorePath, String signedPackagePath) {
        return sign(packagePath, keyStorePath, signedPackagePath,
                Const.KEY_ALIAS,
                Const.STORE_PASSWORD,
                Const.KEY_PASSWORD);
    }

    protected abstract boolean sign(String packagePath, String keyStorePath, String signedPackagePath,
                                String keyAlias,
                                String storePassword,
                                String KeyPassword);

    private static void zipalign(String inputPackagePath, String outputPackagePath) throws Exception{
        try (RandomAccessFile in = new RandomAccessFile(inputPackagePath, "r");
             FileOutputStream out = new FileOutputStream(outputPackagePath)) {
            ZipAlign.alignZip(in, out);
            out.getFD().sync();
        }
        trimAlignedZipTail(outputPackagePath);
    }

    /**
     * zipalign-java 1.0.0 has an unaligned fast path that writes full 8 KiB buffers
     * without honoring the final short read, leaving stale bytes after the ZIP EOCD.
     * apksigner then rejects the APK. Trim back to the EOCD-declared size.
     */
    private static void trimAlignedZipTail(String path) throws IOException {
        try (RandomAccessFile file = new RandomAccessFile(path, "rw")) {
            final long size = file.length();
            final long searchStart = Math.max(0, size - 65557);
            long eocd = -1;
            for (long pos = size - 22; pos >= searchStart; pos--) {
                file.seek(pos);
                if (file.read() == 0x50 && file.read() == 0x4b
                        && file.read() == 0x05 && file.read() == 0x06) {
                    eocd = pos;
                    break;
                }
            }
            if (eocd < 0) return;
            file.seek(eocd + 20);
            int lo = file.read();
            int hi = file.read();
            if (lo < 0 || hi < 0) return;
            long expected = eocd + 22 + ((hi << 8) | lo);
            if (size > expected) {
                file.setLength(expected);
                LogUtils.warn("Trimmed %d stale bytes after ZIP EOCD", size - expected);
            }
        }
    }

    private void processRuleFile() {
        try {
            if(!org.apache.commons.lang3.StringUtils.isBlank(getRulesFilePath())) {
                File file = new File(getRulesFilePath());
                LogUtils.debug("Exclude rules file: %s", file);
                List<String> strings = com.google.common.io.Files.readLines(file, StandardCharsets.UTF_8);
                ProtectRules protectRules = ProtectRules.getInstance();
                if (!strings.isEmpty()) {
                    protectRules.setExcludeRules(strings.toArray(String[]::new));
                } else {
                    LogUtils.debug("Exclude rules file is empty", file);

                }
            }
        }
        catch (IOException e) {
            LogUtils.info("Exclude rules file is unavailable: %s", e.getMessage());
        }
    }

    private void processProtectConfigFile() {
        // Default shell package uses placeholder "<random>", resolved later to "{appPackage}.shell"
        String autoShellPackageName = Const.SHELL_PACKAGE_NAME_AUTO;
        if(org.apache.commons.lang3.StringUtils.isBlank(getProtectConfigFile())) {
            ShellConfig.getInstance().init(autoShellPackageName);
            return;
        }

        try {
            LogUtils.info("Read config file: %s", getProtectConfigFile());
            byte[] bytes = IoUtils.readFile(getProtectConfigFile());
            String configData = new String(bytes, StandardCharsets.UTF_8);
            ShellConfig shellConfigFromFile = JSON.parseObject(configData, ShellConfig.class);

            if(shellConfigFromFile != null) {
                ShellConfig shellConfig = ShellConfig.getInstance();
                if(Const.SHELL_PACKAGE_NAME_AUTO.equals(shellConfigFromFile.getShellPackageName())) {
                    shellConfigFromFile.setShellPackageName(autoShellPackageName);
                }

                LogUtils.info("Use config: %s", shellConfigFromFile);
                shellConfig.init(shellConfigFromFile);

            }
            else {
                ShellConfig.getInstance().init(autoShellPackageName);
            }

        } catch (Exception e) {
            LogUtils.error("Read config file error");
            ShellConfig.getInstance().init(autoShellPackageName);
        }
    }

    /**
     * Resolve auto shell package name to "{applicationPackage}.shell" after package name is known.
     */
    public void resolveDefaultShellPackageName() {
        ShellConfig shellConfig = ShellConfig.getInstance();
        if (!Const.SHELL_PACKAGE_NAME_AUTO.equals(shellConfig.getShellPackageName())) {
            return;
        }

        String packageName = getPackageName();
        if (org.apache.commons.lang3.StringUtils.isBlank(packageName)) {
            String fallback = StringUtils.generateIdentifier(10);
            shellConfig.setShellPackageName(fallback);
            LogUtils.warn("Package name is empty, fallback to random shell package name: %s", fallback);
            return;
        }

        String shellPackageName = packageName + ".shell";
        shellConfig.setShellPackageName(shellPackageName);
        LogUtils.info("Shell package name: %s", shellPackageName);
    }

    private KeyStore loadKeyStore(InputStream inputStream, char[] password) {
        byte[] data;
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = inputStream.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            data = baos.toByteArray();
        } catch (IOException e) {
            return null;
        }
        for (String type : new String[]{"JKS", "PKCS12", "BKS"}) {
            try {
                KeyStore ks = KeyStore.getInstance(type);
                ks.load(new ByteArrayInputStream(data), password);
                LogUtils.info("Loaded keystore as " + type);
                return ks;
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private String computeSignatureSha256() {
        ShellConfig shellConfig = ShellConfig.getInstance();
        ShellConfig.SignatureConfig sigConfig = shellConfig.getSignatureConfig();

        String keystorePath = null;
        String storePassword = Const.STORE_PASSWORD;
        String alias = Const.KEY_ALIAS;

        if (sigConfig != null
                && !org.apache.commons.lang3.StringUtils.isBlank(sigConfig.getKeystore())
                && new File(sigConfig.getKeystore()).exists()) {
            keystorePath = sigConfig.getKeystore();
            if (!org.apache.commons.lang3.StringUtils.isBlank(sigConfig.getStorePassword())) {
                storePassword = sigConfig.getStorePassword();
            }
            if (!org.apache.commons.lang3.StringUtils.isBlank(sigConfig.getAlias())) {
                alias = sigConfig.getAlias();
            }
            LogUtils.info("Computing SHA-256 from signing keystore: " + keystorePath);
        } else {
            LogUtils.info("Computing SHA-256 from default keystore");
        }

        try {
            KeyStore ks = null;
            char[] pwdChars = storePassword.toCharArray();
            if (keystorePath != null) {
                try (FileInputStream fis = new FileInputStream(keystorePath)) {
                    ks = loadKeyStore(fis, pwdChars);
                }
            } else {
                try (InputStream defaultStore = AndroidPackage.class.getClassLoader()
                        .getResourceAsStream(Const.KEY_STORE_ASSET_PATH)) {
                    if (defaultStore == null) {
                        LogUtils.error("Default signing keystore resource is missing: " + Const.KEY_STORE_ASSET_PATH);
                        return null;
                    }
                    ks = loadKeyStore(defaultStore, pwdChars);
                }
            }

            if (ks == null) {
                LogUtils.error("Failed to load keystore");
                return null;
            }

            Certificate cert = ks.getCertificate(alias);
            if (cert == null) {
                LogUtils.error("Certificate not found for alias: " + alias);
                return null;
            }

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(cert.getEncoded());

            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format(Locale.US, "%02x", b));
            }
            return sb.toString();

        } catch (Exception e) {
            LogUtils.error("Failed to compute certificate SHA-256: " + e.getMessage());
            return null;
        }
    }

    /**
     * Fail-closed check for {@code --require-zero-bytecode}. After DPT extraction every
     * method body that existed in the app DEXes must have been moved out: VM-routed
     * methods are native trampolines, DPT methods are stubbed. Anything still holding
     * original bytecode (rule-excluded classes, shared code offsets, bodies that do not
     * fit the stub) aborts the build before packaging, so the shipped DEX never contains
     * recoverable app code.
     */
    public void enforceZeroBytecode() {
        ProtectionReport report = ProtectionReport.getInstance();
        int residual = report.residualCodeCount();
        if (residual > 0) {
            report.addAudit("zero-bytecode", false,
                    residual + " method(s) keep original DEX bytecode");
            throw new IllegalStateException("Zero-bytecode gate rejected the build: "
                    + residual + " method(s) still carry original bytecode in the shipped DEX ("
                    + String.join(", ", report.residualCodeSample(20)) + "). "
                    + "Remove the exclusion or route them through the native VM.");
        }
        report.addAudit("zero-bytecode", true,
                "0 methods keep original DEX bytecode; every body is stubbed or VM-routed");
        LogUtils.info("Zero-bytecode gate passed: no original DEX body remains.");
    }

    public void protect() throws IOException {
        MandatoryMethods.beginBuild();
        String path = "shell-files";
        File shellFiles = new File(FileUtils.getExecutablePath() + File.separator + path);
        if(!shellFiles.exists()) {
            String msg = "Cannot find directory: shell-files!" + shellFiles;
            LogUtils.error(msg);
            throw new FileNotFoundException(msg);
        }

        File willProtectFile = new File(getFilePath());

        if(!willProtectFile.exists()){
            String msg = String.format(Locale.US, "File not exists: %s", getFilePath());
            throw new FileNotFoundException(msg);
        }

        if (isRequireZeroBytecode()) {
            if (isKeepClasses()) {
                throw new IllegalStateException("Zero-bytecode gate cannot keep classes; kept bodies stay in the DEX.");
            }
            if (isDumpCode()) {
                throw new IllegalStateException("Zero-bytecode gate cannot combine with --dump-code; the JSON dump is the original bytecode.");
            }
        }

        if (isOneWaySeal()) {
            if (isKeepClasses()) {
                throw new IllegalStateException("One-way seal cannot keep classes; their method bodies stay recoverable.");
            }
            if (getRulesFilePath() != null && !getRulesFilePath().isEmpty()) {
                throw new IllegalStateException("One-way seal cannot use exclusion rules; excluded classes keep original bytecode.");
            }
            if (isDumpCode()) {
                throw new IllegalStateException("One-way seal cannot dump code items to plaintext JSON.");
            }
            if (isDebuggable()) {
                throw new IllegalStateException("One-way seal cannot build a debuggable APK.");
            }
            if (!isAppComponentFactory()) {
                throw new IllegalStateException("One-way seal requires the bootstrap component factory.");
            }
        }

        // One-way builds move every VM-eligible method instead of the top-N heuristic.
        HighValueVmCoordinator.setFullCoverage(isOneWaySeal());
        HighValueVmCoordinator.setAutoCriticalStrict(isAutoCriticalStrict());

        processRuleFile();
        processProtectConfigFile();

        ShellConfig shellConfig = ShellConfig.getInstance();
        // Merge CLI flags into config-file flags (each bit = one switch)
        shellConfig.setRiskCheckFlags(shellConfig.getRiskCheckFlags() | getRiskCheckFlags());

        if (isOneWaySeal()) {
            if (shellConfig.getRiskCheckFlags() != 0) {
                LogUtils.warn("One-way seal overrides protect-config risk_check_flags; all runtime checks stay enabled.");
            }
            shellConfig.setRiskCheckFlags(0);
        }

        String expectedSign = Parallax.getExpectedSignSha256();
        if (expectedSign != null) {
            shellConfig.setAppSignSha256(expectedSign);
            LogUtils.info("Signature verification pinned to post-protection certificate SHA-256: " + expectedSign);
        } else if (isVerifySign()) {
            String sha256 = computeSignatureSha256();
            if (sha256 != null) {
                shellConfig.setAppSignSha256(sha256);
                LogUtils.info("Signature verification enabled, SHA-256: " + sha256);
            } else if (isOneWaySeal()) {
                throw new IllegalStateException("Signature verification was requested, but the signing certificate could not be read.");
            } else {
                LogUtils.error("Failed to compute certificate SHA-256, signature verification disabled.");
            }
        }

        if (isOneWaySeal()) {
            oneWaySession = OneWaySeal.begin(this);
        }

        JunkCodeGenerator.generateJunkCodeDex(new File(getJunkCodeDexPath()));
    }

}
