package crypto.rc4

import akka.http.scaladsl.ConnectionContext
import com.itextpdf.kernel.pdf.EncryptionConstants
import com.itextpdf.kernel.pdf.PdfDocument
import com.itextpdf.kernel.pdf.PdfWriter
import com.itextpdf.kernel.pdf.WriterProperties
import com.twitter.finagle.Http
import com.twitter.finagle.ssl.CipherSuites
import com.twitter.finagle.ssl.client.SslClientConfiguration
import com.typesafe.sslconfig.ssl.SSLConfigSettings
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.util.Collections
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import org.apache.pdfbox.pdmodel.PDDocument
import org.apache.pdfbox.pdmodel.PDPage
import org.apache.pdfbox.pdmodel.encryption.AccessPermission
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy
import org.apache.poi.hssf.record.crypto.Biff8EncryptionKey
import org.apache.poi.hssf.usermodel.HSSFWorkbook
import org.apache.poi.poifs.crypt.EncryptionInfo
import org.apache.poi.poifs.crypt.EncryptionMode
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.crypto.engines.RC4Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor

object Rc4Samples {
  private val plaintext: Array[Byte] = "rc4 sample payload".getBytes(StandardCharsets.UTF_8)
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

  def rc4WithJca(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("ARCFOUR")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC4")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def rc4WithJcaSecretKeySpec(): Unit = {
    val key = new SecretKeySpec(randomBytes(16), "RC4")
    val cipher = Cipher.getInstance("ARCFOUR/ECB/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def rc4WithJcaPasswordBasedEncryption(): Unit = {
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndRC4_128").generateSecret(new PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWithSHA1AndRC4_128")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 10000))
    cipher.doFinal(plaintext)
  }

  def rc4WithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("ARC4", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ARC4", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def rc4PasswordBasedEncryptionWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyFactory = SecretKeyFactory.getInstance("PBEWITHSHAAND128BITRC4", "BC")
    val key = keyFactory.generateSecret(new PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWITHSHAAND128BITRC4", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 2048))
    cipher.doFinal(plaintext)
  }

  def rc4WithBouncyCastleLightweight(): Unit = {
    val engine = new RC4Engine()
    engine.init(true, new KeyParameter(randomBytes(16)))
    val output = new Array[Byte](plaintext.length)
    engine.processBytes(plaintext, 0, plaintext.length, output, 0)
  }

  def rc4WithBouncyCastlePkcs8Jce(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptorBuilder = new JcePKCSPBEOutputEncryptorBuilder(PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC4)
    encryptorBuilder.setProvider("BC")
    val encryptor = encryptorBuilder.build(password)
    new JcaPKCS8EncryptedPrivateKeyInfoBuilder(samplePrivateKey()).build(encryptor).getEncoded
  }

  def rc4WithJasyptStandardPbeEncryptor(): Unit = {
    val encryptor = new StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithSHA1AndRC4_128")
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def rc4WithApachePoiBinaryRc4(): Unit = {
    val encryptionInfo = new EncryptionInfo(EncryptionMode.binaryRC4)
    val encryptor = encryptionInfo.getEncryptor
    encryptor.confirmPassword("sample-password")
    val fileSystem = new POIFSFileSystem()
    val dataStream = encryptor.getDataStream(fileSystem)
    dataStream.write(plaintext)
    dataStream.close()
    fileSystem.writeFilesystem(new ByteArrayOutputStream())
    fileSystem.close()
  }

  def rc4WithApachePoiHssfCryptoApi(): Unit = {
    Biff8EncryptionKey.setCurrentUserPassword("sample-password")
    try {
      val workbook = new HSSFWorkbook()
      workbook.createSheet("sample").createRow(0).createCell(0).setCellValue("sample plaintext")
      workbook.write(new ByteArrayOutputStream())
      workbook.close()
    } finally {
      Biff8EncryptionKey.setCurrentUserPassword(null)
    }
  }

  def rc4WithApachePdfBoxStandardProtection(): Unit = {
    val document = new PDDocument()
    document.addPage(new PDPage())
    val policy = new StandardProtectionPolicy("owner", "user", new AccessPermission())
    policy.setEncryptionKeyLength(128)
    policy.setPreferAES(false)
    document.protect(policy)
    document.save(new ByteArrayOutputStream())
    document.close()
  }

  def rc4WithITextPdfStandardEncryption(): Unit = {
    val output = new ByteArrayOutputStream()
    val properties = new WriterProperties()
    properties.setStandardEncryption(
      "user".getBytes(StandardCharsets.UTF_8),
      "owner".getBytes(StandardCharsets.UTF_8),
      EncryptionConstants.ALLOW_PRINTING,
      EncryptionConstants.STANDARD_ENCRYPTION_128
    )
    val document = new PdfDocument(new PdfWriter(output, properties))
    document.addNewPage()
    document.close()
  }

  def rc4CipherSuiteWithJsseSslParameters(): Unit = {
    val context = SSLContext.getInstance("TLSv1.2")
    context.init(null, null, null)
    val socket = context.getSocketFactory.createSocket().asInstanceOf[SSLSocket]
    val parameters = new SSLParameters(Array("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), Array("TLSv1.2"))
    socket.setSSLParameters(parameters)
    socket.close()
  }

  def rc4CipherSuiteWithJsseSslSocket(): Unit = {
    val context = SSLContext.getInstance("TLSv1.2")
    context.init(null, null, null)
    val socket = context.getSocketFactory.createSocket().asInstanceOf[SSLSocket]
    socket.setEnabledCipherSuites(Array("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"))
    socket.close()
  }

  def rc4CipherSuiteWithAkkaHttpSslEngine(): Unit = {
    val context = SSLContext.getInstance("TLSv1.2")
    context.init(null, null, null)
    ConnectionContext.httpsClient { (host: String, port: Int) =>
      val engine = context.createSSLEngine(host, port)
      engine.setUseClientMode(true)
      engine.setEnabledCipherSuites(Array("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"))
      engine
    }
  }

  def rc4CipherSuiteWithLightbendSslConfig(): Unit = {
    val settings = SSLConfigSettings()
    settings.withEnabledCipherSuites(Some(List("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA")))
  }

  def rc4CipherSuiteWithFinagle(): Unit = {
    val cipherSuites = CipherSuites.Enabled(Seq("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"))
    val configuration = SslClientConfiguration(cipherSuites = cipherSuites)
    Http.client.withTransport.tls(configuration).newService("localhost:443")
  }

  def rc4CipherSuiteWithOkHttp(): Unit = {
    val connectionSpecBuilder = new ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS)
    connectionSpecBuilder.cipherSuites(CipherSuite.TLS_RSA_WITH_RC4_128_SHA, CipherSuite.TLS_ECDHE_RSA_WITH_RC4_128_SHA)
    val clientBuilder = new OkHttpClient.Builder()
    clientBuilder.connectionSpecs(Collections.singletonList(connectionSpecBuilder.build()))
    clientBuilder.build()
  }
}
