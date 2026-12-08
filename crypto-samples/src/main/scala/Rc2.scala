package crypto.rc2

import java.io.ByteArrayOutputStream
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.RC2ParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.shiro.crypto.cipher.DefaultBlockCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.bc.BcCMSContentEncryptorBuilder
import org.bouncycastle.cms.bc.BcRSAKeyTransRecipientInfoGenerator
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.crypto.engines.RC2Engine
import org.bouncycastle.crypto.engines.RC2WrapEngine
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.RC2Parameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.PKCS8Generator
import org.bouncycastle.openssl.jcajce.JcaMiscPEMGenerator
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.bc.BcPKCS12PBEOutputEncryptorBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor

object Rc2Samples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)
  private val password: Array[Char] = "sample-password".toCharArray

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  private def samplePrivateKey(): PrivateKey = {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    keyPairGenerator.generateKeyPair().getPrivate
  }

  def rc2WithJcaKeyGenerator(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("RC2")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC2/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC2ParameterSpec(128, randomBytes(8)))
    val parameters = AlgorithmParameters.getInstance("RC2")
    parameters.init(cipher.getParameters.getEncoded)
    cipher.doFinal(plaintext)
  }

  def rc2WithJcaSecretKeySpec(): Unit = {
    val key = new SecretKeySpec(randomBytes(16), "RC2")
    val cipher = Cipher.getInstance("RC2/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def rc2WithJcaPasswordBasedEncryption(): Unit = {
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndRC2_128").generateSecret(new PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWithSHA1AndRC2_128")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 1000))
    cipher.doFinal(plaintext)
  }

  def rc2WithJdkPkcs12KeyStore(certificate: X509Certificate): Unit = {
    Security.setProperty("keystore.pkcs12.certProtectionAlgorithm", "PBEWithSHA1AndRC2_40")
    val keyStore = KeyStore.getInstance("PKCS12")
    keyStore.load(null, null)
    keyStore.setCertificateEntry("sample", certificate)
    val output = new ByteArrayOutputStream()
    keyStore.store(output, password)
    output.toByteArray
  }

  def rc2WithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC2", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC2/CBC/PKCS7Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC2ParameterSpec(128, randomBytes(8)))
    cipher.doFinal(plaintext)
    val mac = Mac.getInstance("RC2MAC", "BC")
    mac.init(key)
    mac.doFinal(plaintext)
  }

  def rc2PasswordBasedEncryptionWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyFactory = SecretKeyFactory.getInstance("PBEWITHSHAAND40BITRC2-CBC", "BC")
    val key = keyFactory.generateSecret(new PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWITHSHAAND40BITRC2-CBC", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 2048))
    cipher.doFinal(plaintext)
  }

  def rc2KeyWrapWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC2", "BC")
    keyGenerator.init(128)
    val keyEncryptionKey = keyGenerator.generateKey()
    val keyToWrap = new SecretKeySpec(randomBytes(16), "RC2")
    val cipher = Cipher.getInstance("RC2WRAP", "BC")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    cipher.wrap(keyToWrap)
  }

  def rc2WithBouncyCastleLightweight(): Unit = {
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new RC2Engine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new RC2Parameters(randomBytes(16), 128), randomBytes(8)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def rc2KeyWrapWithBouncyCastleLightweight(): Unit = {
    val keyToWrap = randomBytes(16)
    val wrapEngine = new RC2WrapEngine()
    wrapEngine.init(true, new ParametersWithIV(new RC2Parameters(randomBytes(16)), randomBytes(8)))
    wrapEngine.wrap(keyToWrap, 0, keyToWrap.length)
  }

  def rc2CbcMacWithBouncyCastleLightweight(): Unit = {
    val mac = new CBCBlockCipherMac(new RC2Engine())
    mac.init(new RC2Parameters(randomBytes(16), 128))
    mac.update(plaintext, 0, plaintext.length)
    val output = new Array[Byte](mac.getMacSize)
    mac.doFinal(output, 0)
  }

  def rc2WithBouncyCastleCmsJce(recipient: X509Certificate): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val generator = new CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(recipient).setProvider("BC"))
    val encryptor = new JceCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC, 128).setProvider("BC").build()
    generator.generate(new CMSProcessableByteArray(plaintext), encryptor).getEncoded
  }

  def rc2WithBouncyCastleCmsLightweight(recipient: X509Certificate): Unit = {
    val generator = new CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(new BcRSAKeyTransRecipientInfoGenerator(new X509CertificateHolder(recipient.getEncoded)))
    val encryptor = new BcCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC, 128).build()
    generator.generate(new CMSProcessableByteArray(plaintext), encryptor).getEncoded
  }

  def rc2WithBouncyCastlePkcs8Jce(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JcePKCSPBEOutputEncryptorBuilder(PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC)
      .setProvider("BC")
      .build(password)
    new JcaPKCS8EncryptedPrivateKeyInfoBuilder(samplePrivateKey()).build(encryptor).getEncoded
  }

  def rc2WithBouncyCastlePkcs12Lightweight(): Unit = {
    val encryptor = new BcPKCS12PBEOutputEncryptorBuilder(
      PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC,
      CBCBlockCipher.newInstance(new RC2Engine())
    ).build(password)
    val privateKeyInfo = PrivateKeyInfo.getInstance(samplePrivateKey().getEncoded)
    new PKCS8EncryptedPrivateKeyInfoBuilder(privateKeyInfo).build(encryptor).getEncoded
  }

  def rc2WithBouncyCastleOpenSslPemEncryptor(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JcePEMEncryptorBuilder("RC2-40-CBC").setProvider("BC").build(password)
    val output = new StringWriter()
    val pemWriter = new JcaPEMWriter(output)
    pemWriter.writeObject(new JcaMiscPEMGenerator(samplePrivateKey(), encryptor))
    pemWriter.close()
  }

  def rc2WithBouncyCastleOpenSslPkcs8Encryptor(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.PBE_SHA1_RC2_128)
      .setProvider("BC")
      .setPassword(password)
      .build()
    new JcaPKCS8Generator(samplePrivateKey(), encryptor).generate()
  }

  def rc2WithJasyptStandardPbeEncryptor(): Unit = {
    val encryptor = new StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithSHA1AndRC2_40")
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def rc2WithApacheShiro(): Unit = {
    val cipherService = new DefaultBlockCipherService("RC2")
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    cipherService.setKeySize(128)
    cipherService.setInitializationVectorSize(64)
    val key = cipherService.generateNewKey().getEncoded
    cipherService.encrypt(plaintext, key)
  }
}
